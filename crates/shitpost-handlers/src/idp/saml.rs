//! SAML 2.0 service provider: SP-initiated redirect and assertion callback.
//!
//! `docs/design/identity-federation.md` §3 is the contract. The AuthnRequest
//! carries a `RelayState` naming the single-use `idp_sessions` row; the
//! assertion must be signed by a certificate in the IdP metadata and match
//! `InResponseTo`, `Destination`, `Audience`, `NotOnOrAfter` and the SP entity
//! id before the shared account mapping runs.
//!
//! Only the HTTP-Redirect request binding and HTTP-POST response binding are
//! implemented. The signature is checked over the referenced element with
//! exclusive canonicalisation; XPath transforms are refused rather than
//! approximated.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use http::Request as HttpRequest;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use rsa::RsaPublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use serde_json::{Value as JsonValue, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use x509_parser::parse_x509_certificate;

use super::ldap as idp_ldap;
use super::{
    LEEWAY, bad_request, cached_json, finish_login, found, invalidate, random_hex, resolve_account,
    resolve_redirect, url_encode,
};
use crate::Ctx;

/// Provider id used in the Matrix routes and `getLoginTypes`.
pub const IDP_ID: &str = "saml";

const METADATA_TTL: Duration = Duration::from_secs(60 * 60);

const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const NS_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const ALG_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::forbidden(message)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

fn provider(ctx: &Ctx) -> Result<String> {
    ctx.config
        .idp
        .saml_provider_id()
        .ok_or_else(|| bad_request("No SSO provider configured"))
}

fn acs_url(ctx: &Ctx) -> String {
    ctx.config.idp.callback_url(IDP_ID)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64(value: &str) -> Result<Vec<u8>> {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|error| bad(format!("invalid base64: {error}")))
}

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Metadata {
    entity_id: String,
    sso_url: String,
    certificates: Vec<Vec<u8>>,
    valid_until: Option<i64>,
}

async fn metadata(ctx: &Ctx) -> Result<Metadata> {
    let url = ctx
        .config
        .idp
        .saml_metadata_url
        .clone()
        .ok_or_else(|| bad_request("No SSO provider configured"))?;
    let key = format!("saml_metadata:{url}");
    let document = cached_json(ctx, &key, METADATA_TTL, || async {
        let response =
            ctx.http.get(&url).send().await.map_err(|error| {
                ApiError::internal_error(format!("SAML metadata failed: {error}"))
            })?;
        if !response.status().is_success() {
            return Err(ApiError::internal_error(format!(
                "SAML metadata answered {}",
                response.status()
            )));
        }
        let text = response
            .text()
            .await
            .map_err(|error| ApiError::internal_error(format!("SAML metadata body: {error}")))?;
        parse_metadata(&text).ok_or_else(|| {
            ApiError::internal_error("SAML metadata has no redirect SSO endpoint or signing key")
        })
    })
    .await?;
    let meta = metadata_from_json(&document)?;
    if meta
        .valid_until
        .is_some_and(|until| until < now_secs() - LEEWAY as i64)
    {
        invalidate(ctx, &key).await;
        let document = cached_json(ctx, &key, METADATA_TTL, || async {
            let response = ctx.http.get(&url).send().await.map_err(|error| {
                ApiError::internal_error(format!("SAML metadata failed: {error}"))
            })?;
            let text = response.text().await.map_err(|error| {
                ApiError::internal_error(format!("SAML metadata body: {error}"))
            })?;
            parse_metadata(&text).ok_or_else(|| {
                ApiError::internal_error(
                    "SAML metadata has no redirect SSO endpoint or signing key",
                )
            })
        })
        .await?;
        return metadata_from_json(&document);
    }
    Ok(meta)
}

fn metadata_from_json(document: &JsonValue) -> Result<Metadata> {
    let entity_id = document
        .get("entity_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::internal_error("SAML metadata has no entityID"))?;
    let sso_url = document
        .get("sso_url")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::internal_error("SAML metadata has no SSO URL"))?;
    let certificates = document
        .get("certificates")
        .and_then(JsonValue::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(JsonValue::as_str)
                .filter_map(|value| unb64(value).ok())
                .collect()
        })
        .unwrap_or_default();
    Ok(Metadata {
        entity_id: entity_id.to_owned(),
        sso_url: sso_url.to_owned(),
        certificates,
        valid_until: document.get("valid_until").and_then(JsonValue::as_i64),
    })
}

fn parse_metadata(xml: &str) -> Option<JsonValue> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut entity_id: Option<String> = None;
    let mut valid_until: Option<i64> = None;
    let mut sso_url: Option<String> = None;
    let mut certificates: Vec<String> = Vec::new();
    let mut in_signing_key = false;
    let mut in_certificate = false;

    loop {
        match reader.read_event().ok()? {
            Event::Start(start) => {
                let name = start.name();
                let local = String::from_utf8_lossy(name.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "EntityDescriptor" | "EntitiesDescriptor" => {
                        if entity_id.is_none() {
                            entity_id = attr_value(&start, "entityID");
                            valid_until = attr_value(&start, "validUntil")
                                .and_then(|value| parse_instant(&value));
                        }
                    }
                    "KeyDescriptor" => {
                        in_signing_key = matches!(
                            attr_value(&start, "use").as_deref(),
                            None | Some("") | Some("signing")
                        );
                    }
                    "X509Certificate" => in_certificate = true,
                    "SingleSignOnService"
                        if attr_value(&start, "Binding").as_deref() == Some(BINDING_REDIRECT) =>
                    {
                        sso_url = attr_value(&start, "Location");
                    }
                    _ => {}
                }
            }
            Event::Empty(start) => {
                let name = start.name();
                let local = String::from_utf8_lossy(name.local_name().as_ref()).into_owned();
                if local == "SingleSignOnService"
                    && attr_value(&start, "Binding").as_deref() == Some(BINDING_REDIRECT)
                {
                    sso_url = attr_value(&start, "Location");
                }
            }
            Event::Text(text) => {
                if in_certificate && in_signing_key {
                    let value = text.unescape().ok()?.trim().to_owned();
                    if !value.is_empty() {
                        certificates.push(value);
                    }
                }
            }
            Event::End(end) => {
                let name = end.name();
                let local = String::from_utf8_lossy(name.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "X509Certificate" => in_certificate = false,
                    "KeyDescriptor" => in_signing_key = false,
                    _ => {}
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Some(json!({
        "entity_id": entity_id?,
        "sso_url": sso_url?,
        "certificates": certificates,
        "valid_until": valid_until,
    }))
}

fn attr_value(start: &BytesStart<'_>, wanted: &str) -> Option<String> {
    for attribute in start.attributes().flatten() {
        let key = attribute.key;
        if key.as_ref() == wanted.as_bytes() {
            return attribute
                .unescape_value()
                .ok()
                .map(|value| value.into_owned());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// XML tree
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Node {
    Element(Element),
    Text(String),
}

#[derive(Clone, Debug)]
struct Attr {
    ns: String,
    prefix: String,
    local: String,
    value: String,
}

#[derive(Clone, Debug)]
struct Element {
    ns: String,
    prefix: String,
    local: String,
    attrs: Vec<Attr>,
    decls: Vec<(String, String)>,
    children: Vec<Node>,
}

impl Element {
    fn child(&self, ns: &str, local: &str) -> Option<&Element> {
        self.children.iter().find_map(|node| match node {
            Node::Element(element) if element.ns == ns && element.local == local => Some(element),
            _ => None,
        })
    }

    fn children_named<'a>(
        &'a self,
        ns: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter_map(move |node| match node {
            Node::Element(element) if element.ns == ns && element.local == local => Some(element),
            _ => None,
        })
    }

    fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|attr| attr.local == local && attr.ns.is_empty())
            .map(|attr| attr.value.as_str())
    }

    fn text(&self) -> String {
        let mut out = String::new();
        for child in &self.children {
            if let Node::Text(text) = child {
                out.push_str(text);
            }
        }
        out.trim().to_owned()
    }

    #[cfg(test)]
    fn descendants<'a>(&'a self, out: &mut Vec<&'a Element>) {
        for node in &self.children {
            if let Node::Element(element) = node {
                out.push(element);
                element.descendants(out);
            }
        }
    }
}

fn parse_xml(xml: &str) -> Result<Element> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<Element> = Vec::new();
    let mut scopes: Vec<HashMap<String, String>> = vec![
        [(
            "xml".to_owned(),
            "http://www.w3.org/XML/1998/namespace".to_owned(),
        )]
        .into_iter()
        .collect(),
    ];
    let mut root: Option<Element> = None;

    loop {
        match reader
            .read_event()
            .map_err(|error| bad(format!("invalid SAML XML: {error}")))?
        {
            Event::Start(start) => {
                let element = element_from(&start, scopes.last().unwrap())?;
                let mut scope = scopes.last().unwrap().clone();
                for (prefix, uri) in &element.decls {
                    scope.insert(prefix.clone(), uri.clone());
                }
                scopes.push(scope);
                stack.push(element);
            }
            Event::Empty(start) => {
                let element = element_from(&start, scopes.last().unwrap())?;
                attach(&mut stack, &mut root, element)?;
            }
            Event::End(_) => {
                let element = stack
                    .pop()
                    .ok_or_else(|| bad("SAML XML closes more elements than it opens"))?;
                scopes.pop();
                attach(&mut stack, &mut root, element)?;
            }
            Event::Text(text) => {
                let value = text
                    .unescape()
                    .map_err(|error| bad(format!("SAML text: {error}")))?
                    .into_owned();
                if let Some(current) = stack.last_mut() {
                    current.children.push(Node::Text(value));
                }
            }
            Event::CData(text) => {
                let value = String::from_utf8_lossy(&text).into_owned();
                if let Some(current) = stack.last_mut() {
                    current.children.push(Node::Text(value));
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    root.ok_or_else(|| bad("SAML XML has no root element"))
}

fn attach(stack: &mut [Element], root: &mut Option<Element>, element: Element) -> Result<()> {
    match stack.last_mut() {
        Some(parent) => parent.children.push(Node::Element(element)),
        None => {
            if root.replace(element).is_some() {
                return Err(bad("SAML XML has more than one root element"));
            }
        }
    }
    Ok(())
}

fn element_from(start: &BytesStart<'_>, scope: &HashMap<String, String>) -> Result<Element> {
    let name = start.name();
    let prefix = name
        .prefix()
        .map(|prefix| String::from_utf8_lossy(prefix.as_ref()).into_owned())
        .unwrap_or_default();
    let local = String::from_utf8_lossy(name.local_name().as_ref()).into_owned();
    // Namespace declarations apply to the element's own attributes too, so
    // collect them first and resolve attribute prefixes against the merged
    // scope.
    let mut decls = Vec::new();
    let mut raw_attrs = Vec::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|error| bad(format!("SAML attribute: {error}")))?;
        let key = attribute.key;
        let raw = String::from_utf8_lossy(key.as_ref()).into_owned();
        let value = attribute
            .unescape_value()
            .map_err(|error| bad(format!("SAML attribute value: {error}")))?
            .into_owned();
        if raw == "xmlns" {
            decls.push((String::new(), value));
        } else if let Some(declared) = raw.strip_prefix("xmlns:") {
            decls.push((declared.to_owned(), value));
        } else {
            raw_attrs.push((raw, value));
        }
    }
    let mut full_scope = scope.clone();
    for (declared, uri) in &decls {
        full_scope.insert(declared.clone(), uri.clone());
    }
    let mut attrs = Vec::new();
    for (raw, value) in raw_attrs {
        let (attr_prefix, attr_local) = split_name(&raw);
        let ns = if attr_prefix.is_empty() {
            String::new()
        } else {
            full_scope
                .get(&attr_prefix)
                .cloned()
                .ok_or_else(|| bad(format!("unbound attribute prefix {attr_prefix}")))?
        };
        attrs.push(Attr {
            ns,
            prefix: attr_prefix,
            local: attr_local,
            value,
        });
    }
    let ns = if prefix.is_empty() {
        full_scope.get("").cloned().unwrap_or_default()
    } else {
        full_scope
            .get(&prefix)
            .cloned()
            .ok_or_else(|| bad(format!("unbound element prefix {prefix}")))?
    };
    Ok(Element {
        ns,
        prefix,
        local,
        attrs,
        decls,
        children: Vec::new(),
    })
}

fn split_name(raw: &str) -> (String, String) {
    match raw.split_once(':') {
        Some((prefix, local)) => (prefix.to_owned(), local.to_owned()),
        None => (String::new(), raw.to_owned()),
    }
}

// ---------------------------------------------------------------------------
// Exclusive canonicalisation
// ---------------------------------------------------------------------------

fn escape_text(value: &str, out: &mut String) {
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

fn escape_attr(value: &str, out: &mut String) {
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

/// Canonicalise one element subtree.
///
/// `scope` carries every binding in force (declarations from ancestors and
/// this element); `rendered` carries only the bindings already emitted on the
/// path, so a declaration is emitted at the first element that visibly uses
/// it — the exclusive-c14n rule.
fn canonicalize(
    element: &Element,
    scope: &HashMap<String, String>,
    rendered: &mut HashMap<String, String>,
    out: &mut String,
) {
    let mut scope = scope.clone();
    for (prefix, uri) in &element.decls {
        scope.insert(prefix.clone(), uri.clone());
    }

    let mut used: Vec<String> = Vec::new();
    if element.prefix.is_empty() {
        used.push(String::new());
    } else {
        used.push(element.prefix.clone());
    }
    for attr in &element.attrs {
        if !attr.prefix.is_empty() && attr.prefix != "xml" {
            used.push(attr.prefix.clone());
        }
    }
    used.sort();
    used.dedup();

    let mut declarations: Vec<(String, String)> = Vec::new();
    let mut previous: Vec<(String, Option<String>)> = Vec::new();
    for prefix in &used {
        let wanted = if prefix.is_empty() {
            element.ns.clone()
        } else {
            match scope.get(prefix) {
                Some(uri) => uri.clone(),
                None => continue,
            }
        };
        if rendered.get(prefix) == Some(&wanted) {
            continue;
        }
        previous.push((
            prefix.clone(),
            rendered.insert(prefix.clone(), wanted.clone()),
        ));
        declarations.push((prefix.clone(), wanted));
    }
    declarations.sort_by(|left, right| left.0.cmp(&right.0));

    out.push('<');
    if !element.prefix.is_empty() {
        out.push_str(&element.prefix);
        out.push(':');
    }
    out.push_str(&element.local);
    for (prefix, uri) in &declarations {
        out.push_str(" xmlns");
        if !prefix.is_empty() {
            out.push(':');
            out.push_str(prefix);
        }
        out.push_str("=\"");
        escape_attr(uri, out);
        out.push('"');
    }

    let mut attrs: Vec<&Attr> = element.attrs.iter().collect();
    attrs.sort_by(|left, right| {
        left.ns
            .cmp(&right.ns)
            .then_with(|| left.local.cmp(&right.local))
    });
    for attr in attrs {
        out.push(' ');
        if !attr.prefix.is_empty() {
            out.push_str(&attr.prefix);
            out.push(':');
        }
        out.push_str(&attr.local);
        out.push_str("=\"");
        escape_attr(&attr.value, out);
        out.push('"');
    }
    out.push('>');

    for node in &element.children {
        match node {
            Node::Element(child) => {
                if child.ns == NS_DSIG && child.local == "Signature" {
                    continue;
                }
                canonicalize(child, &scope, rendered, out);
            }
            Node::Text(text) => escape_text(text, out),
        }
    }
    out.push_str("</");
    if !element.prefix.is_empty() {
        out.push_str(&element.prefix);
        out.push(':');
    }
    out.push_str(&element.local);
    out.push('>');

    for (prefix, old) in previous.into_iter().rev() {
        match old {
            Some(value) => rendered.insert(prefix, value),
            None => rendered.remove(&prefix),
        };
    }
}

/// On the path from `root` to the element matching `wanted`, with the
/// namespace bindings in force at the target.
fn path_to<'a>(
    root: &'a Element,
    wanted: &dyn Fn(&Element) -> bool,
    path: &mut Vec<&'a Element>,
) -> bool {
    path.push(root);
    if wanted(root) {
        return true;
    }
    for node in &root.children {
        if let Node::Element(child) = node
            && path_to(child, wanted, path)
        {
            return true;
        }
    }
    path.pop();
    false
}

fn canonicalize_with_path(path: &[&Element], target: &Element) -> String {
    let mut scope: HashMap<String, String> = [(
        "xml".to_owned(),
        "http://www.w3.org/XML/1998/namespace".to_owned(),
    )]
    .into_iter()
    .collect();
    for ancestor in &path[..path.len().saturating_sub(1)] {
        for (prefix, uri) in &ancestor.decls {
            scope.insert(prefix.clone(), uri.clone());
        }
    }
    let mut rendered: HashMap<String, String> = scope.clone();
    let mut out = String::new();
    canonicalize(target, &scope, &mut rendered, &mut out);
    out
}

/// Canonicalise `target` with direct `Signature` children removed (the
/// enveloped-signature transform).
fn canonicalize_enveloped(path: &[&Element], target: &Element) -> String {
    canonicalize_with_path(path, target)
}

// ---------------------------------------------------------------------------
// Signature verification
// ---------------------------------------------------------------------------

fn find_by_id<'a>(root: &'a Element, id: &str) -> Option<&'a Element> {
    if root.attr("ID") == Some(id) {
        return Some(root);
    }
    for child in &root.children {
        if let Node::Element(child) = child
            && let Some(found) = find_by_id(child, id)
        {
            return Some(found);
        }
    }
    None
}

/// Verify the signature and return the assertion it covers.
///
/// The returned element is the only one `complete` may read, and the
/// signature's `Reference` must resolve to one of the Response's **direct**
/// assertion children. A genuine assertion parked in `Extensions` (or any
/// other nesting) is therefore rejected rather than silently consumed next to
/// a forged direct child; with several direct assertions, the signed one wins
/// regardless of document order.
fn verify_signature<'a>(
    root: &'a Element,
    meta: &Metadata,
    destination: &str,
) -> Result<&'a Element> {
    let direct: Vec<&Element> = root.children_named(NS_SAML, "Assertion").collect();
    if direct.is_empty() {
        return Err(bad("SAML response has no direct assertion"));
    }
    let signed = direct
        .iter()
        .copied()
        .find(|assertion| assertion.child(NS_DSIG, "Signature").is_some());
    let signature = match signed {
        Some(assertion) => assertion.child(NS_DSIG, "Signature").unwrap(),
        None => root
            .child(NS_DSIG, "Signature")
            .ok_or_else(|| bad("SAML assertion is not signed"))?,
    };

    let signed_info = signature
        .child(NS_DSIG, "SignedInfo")
        .ok_or_else(|| bad("SAML signature has no SignedInfo"))?;
    let reference = signed_info
        .child(NS_DSIG, "Reference")
        .ok_or_else(|| bad("SAML signature has no Reference"))?;

    let reference_uri = reference
        .attr("URI")
        .ok_or_else(|| bad("SAML Reference has no URI"))?;
    let reference_id = reference_uri
        .strip_prefix('#')
        .ok_or_else(|| bad("SAML Reference URI is not a fragment"))?;
    let referenced =
        find_by_id(root, reference_id).ok_or_else(|| bad("SAML Reference id is not present"))?;
    if !direct
        .iter()
        .any(|assertion| std::ptr::eq(*assertion, referenced))
    {
        return Err(bad("SAML Reference does not point at a direct assertion"));
    }

    let mut enveloped = false;
    let mut canonical = false;
    if let Some(transforms) = reference.child(NS_DSIG, "Transforms") {
        for transform in transforms.children_named(NS_DSIG, "Transform") {
            match transform.attr("Algorithm").unwrap_or_default() {
                NS_ENVELOPED => enveloped = true,
                NS_EXC_C14N => canonical = true,
                other => return Err(bad(format!("unsupported SAML transform {other}"))),
            }
        }
    }

    let digest_method = reference
        .child(NS_DSIG, "DigestMethod")
        .and_then(|method| method.attr("Algorithm"))
        .ok_or_else(|| bad("SAML Reference has no DigestMethod"))?;
    let digest_value = reference
        .child(NS_DSIG, "DigestValue")
        .map(Element::text)
        .ok_or_else(|| bad("SAML Reference has no DigestValue"))?;

    let mut path = Vec::new();
    if !path_to(
        root,
        &|element| std::ptr::eq(element, referenced),
        &mut path,
    ) {
        return Err(bad("SAML Reference id is unreachable"));
    }
    let canonical_assertion = canonicalize_enveloped(&path, referenced);
    let computed = match digest_method {
        ALG_SHA256 => Sha256::digest(canonical_assertion.as_bytes()).to_vec(),
        ALG_SHA1 => Sha1::digest(canonical_assertion.as_bytes()).to_vec(),
        other => return Err(bad(format!("unsupported SAML digest {other}"))),
    };
    let expected = unb64(&digest_value)?;
    if !super::constant_time_eq(&computed, &expected) {
        return Err(bad("SAML digest mismatch"));
    }

    let algorithm = signed_info
        .child(NS_DSIG, "SignatureMethod")
        .and_then(|method| method.attr("Algorithm"))
        .ok_or_else(|| bad("SAML signature has no SignatureMethod"))?;
    let canonicalization = signed_info
        .child(NS_DSIG, "CanonicalizationMethod")
        .and_then(|method| method.attr("Algorithm"))
        .ok_or_else(|| bad("SAML signature has no CanonicalizationMethod"))?;
    if canonicalization != NS_EXC_C14N {
        return Err(bad(format!(
            "unsupported SAML canonicalization {canonicalization}"
        )));
    }
    let _ = (enveloped, canonical);

    let mut signed_info_path = Vec::new();
    if !path_to(
        root,
        &|element| std::ptr::eq(element, signed_info),
        &mut signed_info_path,
    ) {
        return Err(bad("SAML SignedInfo is unreachable"));
    }
    let canonical_signed_info = canonicalize_with_path(&signed_info_path, signed_info);

    let signature_value = signature
        .child(NS_DSIG, "SignatureValue")
        .map(Element::text)
        .ok_or_else(|| bad("SAML signature has no SignatureValue"))?;
    let signature_bytes = unb64(&signature_value)?;

    for certificate in &meta.certificates {
        let Ok((_, certificate)) = parse_x509_certificate(certificate) else {
            continue;
        };
        let Ok(key) = RsaPublicKey::from_public_key_der(certificate.public_key().raw) else {
            continue;
        };
        let Ok(signature) = Signature::try_from(signature_bytes.as_slice()) else {
            continue;
        };
        let verified = match algorithm {
            ALG_RSA_SHA256 => VerifyingKey::<Sha256>::new(key)
                .verify(canonical_signed_info.as_bytes(), &signature)
                .is_ok(),
            ALG_RSA_SHA1 => VerifyingKey::<Sha1>::new(key)
                .verify(canonical_signed_info.as_bytes(), &signature)
                .is_ok(),
            _ => false,
        };
        if verified {
            return Ok(referenced);
        }
    }
    let _ = destination;
    Err(bad("SAML signature does not verify"))
}

// ---------------------------------------------------------------------------
// Redirect
// ---------------------------------------------------------------------------

pub async fn begin(ctx: &Ctx, idp_id: &str, redirect_url: &str) -> Result<String> {
    if !idp_id.is_empty() && idp_id != IDP_ID {
        return Err(ApiError::not_found("Unknown SSO provider"));
    }
    let provider = provider(ctx)?;
    let meta = metadata(ctx).await?;
    repo::identity::delete_expired_idp_sessions(&ctx.database).await?;

    let id = random_hex(ctx, 16).await?;
    let state = random_hex(ctx, 32).await?;
    let redirect_url = resolve_redirect(ctx, redirect_url);
    crate::auth::session_store::create_idp(
        ctx,
        &id,
        &provider,
        &state,
        "",
        "",
        &redirect_url,
        ctx.config.idp.session_ttl.as_millis() as i64,
    )
    .await?;

    let request_id = format!("_{}", random_hex(ctx, 16).await?);
    let instant = iso8601(now_secs());
    let acs = acs_url(ctx);
    let entity = ctx.config.idp.saml_sp_entity_id();
    let format = &ctx.config.idp.saml_name_id_format;
    let request = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
         ID=\"{request_id}\" Version=\"2.0\" IssueInstant=\"{instant}\" \
         Destination=\"{destination}\" AssertionConsumerServiceURL=\"{acs}\" \
         ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">\
         <saml:Issuer>{issuer}</saml:Issuer>\
         <samlp:NameIDPolicy Format=\"{format}\" AllowCreate=\"true\"/>\
         </samlp:AuthnRequest>",
        destination = xml_escape(&meta.sso_url),
        acs = xml_escape(&acs),
        issuer = xml_escape(&entity),
        format = xml_escape(format),
    );
    let compressed = deflate(request.as_bytes())?;
    let encoded = b64(&compressed);
    Ok(format!(
        "{}?SAMLRequest={}&RelayState={}",
        meta.sso_url,
        url_encode(&encoded),
        url_encode(&state)
    ))
}

fn deflate(input: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write as _;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(input)
        .map_err(|error| ApiError::internal_error(format!("SAML deflate: {error}")))?;
    encoder
        .finish()
        .map_err(|error| ApiError::internal_error(format!("SAML deflate: {error}")))
}

fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// [`xml_escape`] for callers outside the module (the provider chooser).
pub fn xml_escape_public(value: &str) -> String {
    xml_escape(value)
}

// ---------------------------------------------------------------------------
// Callback
// ---------------------------------------------------------------------------

/// Complete a login from an HTTP-POST form (`SAMLResponse`, `RelayState`).
pub async fn complete(ctx: &Ctx, form: &str) -> Result<String> {
    let params: HashMap<String, String> = form
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            Some((url_decode(key), url_decode(value)))
        })
        .collect();

    let response = params
        .get("SAMLResponse")
        .ok_or_else(|| bad("SAML response is missing"))?;
    let state = params
        .get("RelayState")
        .ok_or_else(|| bad("SAML RelayState is missing"))?;

    let session = crate::auth::session_store::consume_idp(ctx, state)
        .await?
        .ok_or_else(|| bad("Invalid or replayed SAML state"))?;
    let provider = provider(ctx)?;
    if session.provider != provider {
        return Err(bad("SAML state was issued for another provider"));
    }
    let meta = metadata(ctx).await?;

    let xml = String::from_utf8(unb64(response)?)
        .map_err(|error| bad(format!("SAML response is not UTF-8: {error}")))?;
    let root = parse_xml(&xml)?;
    if root.ns != NS_SAMLP || root.local != "Response" {
        return Err(bad("SAML document is not a Response"));
    }

    // Unsolicited responses are refused.
    if root.attr("InResponseTo") != Some(state.as_str()) {
        return Err(bad("SAML InResponseTo does not match the request"));
    }
    let destination = acs_url(ctx);
    if let Some(value) = root.attr("Destination")
        && value != destination
    {
        return Err(bad("SAML Destination does not match the ACS"));
    }
    if let Some(status) = root.child(NS_SAMLP, "Status")
        && status
            .child(NS_SAMLP, "StatusCode")
            .and_then(|code| code.attr("Value"))
            != Some(STATUS_SUCCESS)
    {
        return Err(bad("SAML status is not Success"));
    }

    let assertion = verify_signature(&root, &meta, &destination)?;

    let issuer = assertion
        .child(NS_SAML, "Issuer")
        .map(Element::text)
        .ok_or_else(|| bad("SAML assertion has no issuer"))?;
    if issuer != meta.entity_id {
        return Err(bad("SAML assertion issuer does not match metadata"));
    }

    let subject = assertion
        .child(NS_SAML, "Subject")
        .ok_or_else(|| bad("SAML assertion has no subject"))?;
    let name_id = subject
        .child(NS_SAML, "NameID")
        .map(Element::text)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| bad("SAML assertion has no NameID"))?;

    let now = now_secs();
    let leeway = LEEWAY as i64;
    let mut confirmation_seen = false;
    for confirmation in subject.children_named(NS_SAML, "SubjectConfirmation") {
        let Some(confirmations) = confirmation.child(NS_SAML, "SubjectConfirmationData") else {
            continue;
        };
        confirmation_seen = true;
        if let Some(recipient) = confirmations.attr("Recipient")
            && recipient != destination
        {
            return Err(bad("SAML Recipient does not match the ACS"));
        }
        if let Some(response_to) = confirmations.attr("InResponseTo")
            && response_to != state
        {
            return Err(bad("SAML SubjectConfirmation InResponseTo mismatch"));
        }
        if let Some(until) = confirmations.attr("NotOnOrAfter").and_then(parse_instant)
            && until + leeway < now
        {
            return Err(bad("SAML subject confirmation has expired"));
        }
    }
    if !confirmation_seen {
        return Err(bad("SAML assertion has no subject confirmation"));
    }

    if let Some(conditions) = assertion.child(NS_SAML, "Conditions") {
        if let Some(not_before) = conditions.attr("NotBefore").and_then(parse_instant)
            && not_before - leeway > now
        {
            return Err(bad("SAML assertion is not yet valid"));
        }
        if let Some(until) = conditions.attr("NotOnOrAfter").and_then(parse_instant)
            && until + leeway < now
        {
            return Err(bad("SAML assertion has expired"));
        }
        let entity = ctx.config.idp.saml_sp_entity_id();
        if let Some(restriction) = conditions.child(NS_SAML, "AudienceRestriction")
            && !restriction
                .children_named(NS_SAML, "Audience")
                .any(|audience| audience.text() == entity)
        {
            return Err(bad("SAML audience does not include this SP"));
        }
    }

    let (preferred_username, mut email, mut groups) = attributes(ctx, assertion);

    // LDAP/SAML combination: with a directory configured the assertion also
    // names the directory account (the NameID is normally the uid; an address
    // is tried as the mail attribute). Directory groups fill in when the IdP
    // supplied none, and an account already linked through the directory or
    // its mail is reused instead of provisioning a second one.
    let mut ldap_dn: Option<String> = None;
    if ctx.config.ldap.is_enabled() {
        let settings = &ctx.config.ldap;
        let mut found = idp_ldap::find_user(settings, &name_id).await?;
        if found.is_none()
            && let Some(mail) = email
                .clone()
                .or_else(|| name_id.contains('@').then(|| name_id.clone()))
        {
            found = idp_ldap::find_user_by_mail(settings, &mail).await?;
        }
        if let Some(directory) = found {
            if email.is_none() && !directory.mail.is_empty() {
                email = Some(directory.mail.clone());
            }
            if groups.is_empty() && !directory.groups.is_empty() {
                groups = directory.groups.clone();
            }
            ldap_dn = Some(directory.dn);
        }
    }

    let user_id = match repo::accounts::get_user_by_external_id(&ctx.database, &provider, &name_id)
        .await?
    {
        Some(user_id) => {
            refuse_deactivated(ctx, &user_id).await?;
            user_id
        }
        None => {
            let linked = match &ldap_dn {
                Some(dn) if ctx.config.ldap.is_enabled() => {
                    let provider = ctx.config.ldap.provider_id();
                    match provider {
                        Some(provider) => {
                            repo::accounts::get_user_by_external_id(&ctx.database, &provider, dn)
                                .await?
                        }
                        None => None,
                    }
                }
                _ => None,
            };
            let linked = match linked {
                Some(user_id) => Some(user_id),
                None => match &email {
                    Some(mail) => {
                        repo::accounts::get_user_id_by_threepid(&ctx.database, "email", mail)
                            .await?
                    }
                    None => None,
                },
            };
            match linked {
                Some(user_id) => {
                    refuse_deactivated(ctx, &user_id).await?;
                    repo::accounts::record_user_external_id(
                        &ctx.database,
                        &provider,
                        &name_id,
                        &user_id,
                    )
                    .await?;
                    user_id
                }
                None => {
                    resolve_account(
                        ctx,
                        &provider,
                        &name_id,
                        preferred_username.as_deref(),
                        email.as_deref(),
                    )
                    .await?
                }
            }
        }
    };

    // Directory groups stay under the directory provider so a grant made for
    // an LDAP group applies whichever login path produced the identity.
    if let (Some(dn), Some(ldap_provider)) = (&ldap_dn, ctx.config.ldap.provider_id()) {
        let ldap_groups = idp_ldap::groups_for_dn(&ctx.config.ldap, dn).await?;
        super::reconcile_groups(ctx, &ldap_provider, &user_id, &ldap_groups).await?;
    }

    finish_login(
        ctx,
        &provider,
        state,
        &session.redirect_url,
        &user_id,
        &groups,
    )
    .await
}

async fn refuse_deactivated(ctx: &Ctx, user_id: &str) -> Result<()> {
    if repo::accounts::get_user_deactivated_status(&ctx.database, user_id).await? {
        return Err(ApiError::new(
            http::StatusCode::FORBIDDEN,
            ruma::api::error::ErrorKind::UserDeactivated,
            "This account has been deactivated",
        ));
    }
    Ok(())
}

/// `(preferred_username, email, groups)` from the assertion's attributes.
fn attributes(ctx: &Ctx, assertion: &Element) -> (Option<String>, Option<String>, Vec<String>) {
    let mut preferred_username = None;
    let mut email = None;
    let mut groups = Vec::new();
    let Ok(statement) = assertion.child(NS_SAML, "AttributeStatement").ok_or(()) else {
        return (preferred_username, email, groups);
    };
    for attribute in statement.children_named(NS_SAML, "Attribute") {
        let Some(name) = attribute.attr("Name") else {
            continue;
        };
        let values: Vec<String> = attribute
            .children_named(NS_SAML, "AttributeValue")
            .map(Element::text)
            .filter(|value| !value.is_empty())
            .collect();
        match name {
            "email" | "mail" | "urn:oid:0.9.2342.19200300.100.1.3" => {
                email = values.first().cloned();
            }
            "preferred_username" | "displayName" | "urn:oid:2.16.840.1.113730.3.1.241" => {
                preferred_username = values.first().cloned();
            }
            name if name == ctx.config.idp.saml_group_attribute => groups = values,
            _ => {}
        }
    }
    (preferred_username, email, groups)
}

fn url_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                match u8::from_str_radix(&value[index + 1..index + 3], 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Instants
// ---------------------------------------------------------------------------

/// Parse `YYYY-MM-DDTHH:MM:SS(.fff)?Z` to Unix seconds.
fn parse_instant(value: &str) -> Option<i64> {
    let value = value.trim();
    let value = value.strip_suffix('Z')?;
    let (date, time) = value.split_once('T')?;
    let mut parts = date.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time = time.split('.').next()?;
    let mut parts = time.split(':');
    let hour: i64 = parts.next()?.parse().ok()?;
    let minute: i64 = parts.next()?.parse().ok()?;
    let second: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// `YYYY-MM-DDTHH:MM:SSZ` from Unix seconds.
fn iso8601(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        (rest % 3_600) / 60,
        rest % 60
    )
}

/// Howard Hinnant's `days_from_civil`.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

/// Build a 302 response. Kept here so the authentication module can share the
/// shape without importing `super`.
pub fn redirect(location: &str) -> Result<axum::response::Response> {
    found(location)
}

/// Read the POST form out of a callback request.
pub fn form_of(request: &HttpRequest<bytes::Bytes>) -> String {
    String::from_utf8_lossy(request.body()).into_owned()
}

#[cfg(test)]
mod tests {
    use rsa::pkcs1v15::SigningKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{SignatureEncoding, Signer};

    use super::*;

    const CERT: &[u8] = include_bytes!("../../tests/fixtures/saml-cert.der");
    const KEY: &str = include_str!("../../tests/fixtures/saml-key.pem");

    #[test]
    fn instants_round_trip() {
        for value in [0, 1_000_000, 1_700_000_000, 2_000_000_000] {
            assert_eq!(parse_instant(&iso8601(value)), Some(value));
        }
        assert_eq!(parse_instant("2026-12-05T07:00:00Z"), Some(1_796_454_000));
        assert_eq!(parse_instant("nope"), None);
    }

    #[test]
    fn exclusive_canonicalization_sorts_and_prunes() {
        let xml =
            r#"<r xmlns:z="urn:z" xmlns:a="urn:a" xmlns="urn:d" z:b="2" a:a="1"><c z:x="y"/></r>"#;
        let root = parse_xml(xml).unwrap();
        let mut rendered = std::collections::HashMap::new();
        let mut out = String::new();
        canonicalize(
            &root,
            &std::collections::HashMap::new(),
            &mut rendered,
            &mut out,
        );
        assert_eq!(
            out,
            r#"<r xmlns="urn:d" xmlns:a="urn:a" xmlns:z="urn:z" a:a="1" z:b="2"><c z:x="y"></c></r>"#
        );
    }

    fn metadata() -> Metadata {
        Metadata {
            entity_id: "https://idp.example.org/metadata".to_owned(),
            sso_url: "https://idp.example.org/sso".to_owned(),
            certificates: vec![CERT.to_vec()],
            valid_until: None,
        }
    }

    fn response_xml(state: &str, destination: &str, expired: bool) -> String {
        let now = now_secs();
        let not_before = iso8601(now - 60);
        let not_after = iso8601(if expired { now - 120 } else { now + 300 });
        let entity = "https://idp.example.org/metadata";
        format!(
            r##"<samlp:Response xmlns:samlp="{NS_SAMLP}" xmlns:saml="{NS_SAML}" ID="_r1" Version="2.0" IssueInstant="{not_before}" Destination="{destination}" InResponseTo="{state}">
<samlp:Status><samlp:StatusCode Value="{STATUS_SUCCESS}"/></samlp:Status>
<saml:Assertion ID="_a1" Version="2.0" IssueInstant="{not_before}">
<saml:Issuer>{entity}</saml:Issuer>
<ds:Signature xmlns:ds="{NS_DSIG}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{NS_EXC_C14N}"/><ds:SignatureMethod Algorithm="{ALG_RSA_SHA256}"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="{NS_ENVELOPED}"/><ds:Transform Algorithm="{NS_EXC_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{ALG_SHA256}"/><ds:DigestValue>DIGEST</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>PLACEHOLDER</ds:SignatureValue></ds:Signature>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">alice</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{destination}" InResponseTo="{state}" NotOnOrAfter="{not_after}"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}"><saml:AudienceRestriction><saml:Audience>{destination}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
</saml:Assertion>
</samlp:Response>"##
        )
    }

    fn sign(xml: &str) -> String {
        let root = parse_xml(xml).unwrap();
        let mut all = Vec::new();
        root.descendants(&mut all);
        let assertion = all
            .iter()
            .copied()
            .find(|element| element.ns == NS_SAML && element.local == "Assertion")
            .unwrap();
        let signature = assertion.child(NS_DSIG, "Signature").unwrap();
        let signed_info = signature.child(NS_DSIG, "SignedInfo").unwrap();
        let reference = signed_info.child(NS_DSIG, "Reference").unwrap();
        assert!(reference.child(NS_DSIG, "DigestValue").is_some());

        let mut path = Vec::new();
        assert!(path_to(
            &root,
            &|element| std::ptr::eq(element, assertion),
            &mut path
        ));
        let canonical = canonicalize_enveloped(&path, assertion);
        let digest_value =
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(canonical.as_bytes()));
        let xml = xml.replace("DIGEST", &digest_value);

        let root = parse_xml(&xml).unwrap();
        let mut all = Vec::new();
        root.descendants(&mut all);
        let signed_info = all
            .iter()
            .copied()
            .find(|element| element.ns == NS_DSIG && element.local == "SignedInfo")
            .unwrap();
        let mut path = Vec::new();
        assert!(path_to(
            &root,
            &|element| std::ptr::eq(element, signed_info),
            &mut path
        ));
        let canonical = canonicalize_with_path(&path, signed_info);

        let key = RsaPrivateKey::from_pkcs8_pem(KEY).unwrap();
        let signing = SigningKey::<Sha256>::new(key);
        let signature: Signature = signing.sign(canonical.as_bytes());
        let encoded = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        xml.replace("PLACEHOLDER", &encoded)
    }

    use rsa::RsaPrivateKey;

    #[test]
    fn a_signed_assertion_verifies() {
        let destination = "https://hs.example.org/_matrix/client/v3/login/sso/callback/saml";
        let xml = sign(&response_xml("state-1", destination, false));
        let root = parse_xml(&xml).unwrap();
        verify_signature(&root, &metadata(), destination).unwrap();
    }

    #[test]
    fn tampering_breaks_the_digest() {
        let destination = "https://hs.example.org/acs";
        let xml = sign(&response_xml("state-1", destination, false));
        let xml = xml.replace("alice", "mallory");
        let root = parse_xml(&xml).unwrap();
        assert!(verify_signature(&root, &metadata(), destination).is_err());
    }

    #[test]
    fn another_certificate_does_not_verify() {
        let destination = "https://hs.example.org/acs";
        let xml = sign(&response_xml("state-1", destination, false));
        let root = parse_xml(&xml).unwrap();
        let mut meta = metadata();
        meta.certificates = vec![include_bytes!("../../tests/fixtures/idp-signing.pem").to_vec()];
        assert!(verify_signature(&root, &meta, destination).is_err());
    }

    #[test]
    fn metadata_parses_the_redirect_endpoint_and_certificate() {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org/metadata"><md:IDPSSODescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{NS_DSIG}"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
            base64::engine::general_purpose::STANDARD.encode(CERT)
        );
        let parsed = parse_metadata(&xml).unwrap();
        assert_eq!(parsed["entity_id"], "https://idp.example.org/metadata");
        assert_eq!(parsed["sso_url"], "https://idp.example.org/sso");
        assert_eq!(parsed["certificates"].as_array().unwrap().len(), 1);
    }

    fn split_assertion(xml: &str) -> (&str, &str, &str) {
        let start = xml.find("<saml:Assertion").unwrap();
        let end = xml.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
        (&xml[..start], &xml[start..end], &xml[end..])
    }

    fn forged_assertion(destination: &str) -> String {
        let now = now_secs();
        let not_before = iso8601(now - 60);
        let not_after = iso8601(now + 300);
        format!(
            r#"<saml:Assertion xmlns:saml="{NS_SAML}" ID="_forged" Version="2.0" IssueInstant="{not_before}"><saml:Issuer>https://idp.example.org/metadata</saml:Issuer><saml:Subject><saml:NameID>mallory</saml:NameID><saml:SubjectConfirmation><saml:SubjectConfirmationData Recipient="{destination}" NotOnOrAfter="{not_after}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}"/></saml:Assertion>"#
        )
    }

    #[test]
    fn assertion_parked_in_extensions_is_rejected() {
        let destination = "https://hs.example.org/acs";
        let signed = sign(&response_xml("state-1", destination, false));
        let (before, assertion, after) = split_assertion(&signed);
        // Genuine assertion first in document order, but nested; a forged
        // direct child is the only direct assertion the old code consumed.
        let nested = format!("{before}<samlp:Extensions>{assertion}</samlp:Extensions>{after}");
        let xml = nested.replace(
            "</samlp:Response>",
            &format!("{}</samlp:Response>", forged_assertion(destination)),
        );
        let root = parse_xml(&xml).unwrap();
        assert!(verify_signature(&root, &metadata(), destination).is_err());
    }

    #[test]
    fn signed_direct_assertion_beats_a_forged_first_child() {
        let destination = "https://hs.example.org/acs";
        let signed = sign(&response_xml("state-1", destination, false));
        let (before, assertion, after) = split_assertion(&signed);
        // Forged assertion is the first direct child; the signed genuine one
        // comes after it. The returned element must be the signed one.
        let xml = format!(
            "{before}{}{assertion}{after}",
            forged_assertion(destination)
        );
        let root = parse_xml(&xml).unwrap();
        let verified = verify_signature(&root, &metadata(), destination).unwrap();
        let name_id = verified
            .child(NS_SAML, "Subject")
            .and_then(|subject| subject.child(NS_SAML, "NameID"))
            .map(Element::text)
            .unwrap();
        assert_eq!(name_id, "alice");
    }

    #[test]
    fn unsupported_transforms_are_refused() {
        let destination = "https://hs.example.org/acs";
        let xml = sign(&response_xml("state-1", destination, false))
            .replace(NS_ENVELOPED, "urn:example:xpath");
        let root = parse_xml(&xml).unwrap();
        assert!(verify_signature(&root, &metadata(), destination).is_err());
    }
    // ---- end-to-end callback against a local metadata server -------------

    use std::time::Duration;

    use axum::{Router, routing::get};
    use bytes::Bytes;
    use http::header;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, LdapConfig, MediaConfig, RegistrationConfig, ThreepidConfig,
        TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use crate::Ctx;

    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(index) => stripped.push_str(&line[..index]),
                None => stripped.push_str(line),
            }
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../shitpost-data/src/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).unwrap();
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            }
        }
        db
    }

    async fn metadata_server() -> String {
        let xml = format!(
            r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org/metadata"><md:IDPSSODescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{NS_DSIG}"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"##,
            base64::engine::general_purpose::STANDARD.encode(CERT)
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/metadata",
            get(move || {
                let xml = xml.clone();
                async move { xml }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{address}/metadata")
    }

    async fn ctx_for(metadata_url: &str) -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            idp: IdpConfig {
                saml_metadata_url: Some(metadata_url.to_owned()),
                redirect_base: "https://client.example".to_owned(),
                auto_provision: true,
                default_permissions: Vec::new(),
                ..IdpConfig::default()
            },
            ldap: LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig::default(),
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(3600),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(120),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    #[tokio::test]
    async fn full_callback_provisions_and_mints_a_login_token() {
        let metadata = metadata_server().await;
        let ctx = ctx_for(&metadata).await;
        let url = begin(&ctx, IDP_ID, "https://client.example/app")
            .await
            .unwrap();
        let relay = url.split("RelayState=").nth(1).unwrap();
        let state = url_decode(relay);
        let destination = ctx.config.idp.callback_url(IDP_ID);
        let xml = sign(&response_xml(&state, &destination, false));
        let form = format!(
            "SAMLResponse={}&RelayState={}",
            url_encode(&base64::engine::general_purpose::STANDARD.encode(xml)),
            relay
        );
        let location = complete(&ctx, &form).await.unwrap();
        assert!(location.starts_with("https://client.example/app?loginToken="));
        let token = location.split("loginToken=").nth(1).unwrap();

        let response = crate::authentication::login(
            &ctx,
            HttpRequest::builder()
                .method(http::Method::POST)
                .uri("/_matrix/client/v3/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(
                    json!({ "type": "m.login.token", "token": token }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: JsonValue = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["user_id"], "@alice:example.org");
    }

    #[tokio::test]
    async fn expired_assertion_and_replayed_state_are_refused() {
        let metadata = metadata_server().await;
        let ctx = ctx_for(&metadata).await;
        let url = begin(&ctx, IDP_ID, "https://client.example/")
            .await
            .unwrap();
        let relay = url.split("RelayState=").nth(1).unwrap().to_owned();
        let state = url_decode(&relay);
        let destination = ctx.config.idp.callback_url(IDP_ID);

        let xml = sign(&response_xml(&state, &destination, true));
        let form = format!(
            "SAMLResponse={}&RelayState={}",
            url_encode(&base64::engine::general_purpose::STANDARD.encode(xml)),
            relay
        );
        let error = complete(&ctx, &form).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
        // The state was consumed even though the assertion was stale.
        let error = complete(&ctx, &form).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }
    fn assertion_span(xml: &str) -> (usize, usize) {
        let start = xml.find("<saml:Assertion").unwrap();
        let end = xml.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
        (start, end)
    }

    #[test]
    fn forged_first_direct_assertion_does_not_shadow_the_signed_one() {
        let destination = "https://hs.example.org/acs";
        let xml = sign(&response_xml("state-1", destination, false));
        let (start, end) = assertion_span(&xml);
        let assertion = &xml[start..end];
        let without = format!("{}{}", &xml[..start], &xml[end..]);
        let open_end = without.find('>').unwrap() + 1;
        let forged_first = format!(
            "{}{}{}{}",
            &without[..open_end],
            forged_assertion("mallory"),
            assertion,
            &without[open_end..]
        );
        let root = parse_xml(&forged_first).unwrap();
        let direct: Vec<&Element> = root.children_named(NS_SAML, "Assertion").collect();
        assert_eq!(direct.len(), 2);
        assert_eq!(direct[0].attr("ID"), Some("_forged"));
        let verified = verify_signature(&root, &metadata(), destination).unwrap();
        assert_eq!(verified.attr("ID"), Some("_a1"));
        let name_id = verified
            .child(NS_SAML, "Subject")
            .and_then(|subject| subject.child(NS_SAML, "NameID"))
            .map(Element::text)
            .unwrap();
        assert_eq!(name_id, "alice");
    }
}
