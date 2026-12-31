//! One proof for one original address over the caller's selected proxy.
//! Never resolve the candidate for dialing, update DNS caches, or follow redirects.
use super::{
    provider_hosts::check_public_peers,
    upstream::{invalid, question, validate},
};
use crate::{profile::Route, socks::Target};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{DNSClass, RData, RecordType},
};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use std::{io, net::IpAddr, sync::Arc, time::Duration};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

#[cfg(test)]
mod tests;

const HOST: &str = "dns.google";
const MEDIA: &str = "application/dns-message";
const LIMIT: usize = 65535;

pub(crate) async fn google(
    route: &Route,
    resolver: &Target,
    name: &str,
    expected: IpAddr,
) -> io::Result<Option<Duration>> {
    if !matches!(route, Route::Proxy { .. })
        || resolver.domain() != Some(HOST)
        || resolver.port() != 443
        || !crate::hello::routable_name(name)
        || expected != expected.to_canonical()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    check_public_peers(&[expected])?;
    let kind = if expected.is_ipv4() {
        RecordType::A
    } else {
        RecordType::AAAA
    };
    let query = question(name, kind)?;
    let stream = crate::open_route(route, resolver)
        .await
        .map_err(|e| io::Error::new(e.kind, e.stage))?;
    let mut tls = crate::tls::client_config(None)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server = rustls::pki_types::ServerName::try_from(HOST)
        .map_err(|_| invalid("invalid recheck resolver"))?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(server, stream)
        .await?;
    let wire = post(stream, &query).await?;
    proof(&query, &wire, expected)
}

async fn post<S>(stream: S, query: &Message) -> io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let body = query
        .to_vec()
        .map_err(|_| invalid("invalid recheck question"))?;
    let request = Request::post("/dns-query")
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, MEDIA)
        .header(header::ACCEPT, MEDIA)
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .map_err(io::Error::other)?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_headers(64)
        .max_buf_size(16384)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    // Dropping the caller's deadline future also stops the connection driver.
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let res = sender
        .send_request(request)
        .await
        .map_err(io::Error::other)?;
    let headers = res.headers();
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    if res.status() != StatusCode::OK
        || !types
            .next()
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(MEDIA.as_bytes()))
        || types.next().is_some()
        || headers.contains_key(header::CONTENT_ENCODING)
        || headers.get(header::CONTENT_LENGTH).is_some_and(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .is_none_or(|n| n > LIMIT)
        })
    {
        return Err(invalid("invalid recheck HTTP response"));
    }
    let mut body = res.into_body();
    let mut wire = Vec::new();
    while let Some(frame) = body.frame().await {
        let data = frame
            .map_err(io::Error::other)?
            .into_data()
            .map_err(|_| invalid("unexpected recheck trailers"))?;
        if data.len() > LIMIT - wire.len() {
            return Err(invalid("oversized recheck body"));
        }
        wire.extend_from_slice(&data);
    }
    Ok(wire)
}

fn proof(query: &Message, wire: &[u8], expected: IpAddr) -> io::Result<Option<Duration>> {
    let reply = validate(query, wire)?;
    address_proof(&reply, expected)
}

/// The caller has already checked the transaction and question against its
/// wire query. Require the same strict RRset for both TCP and UDP rechecks.
pub(super) fn address_proof(reply: &Message, expected: IpAddr) -> io::Result<Option<Duration>> {
    if reply.truncated() {
        return Err(invalid("truncated recheck response"));
    }
    if reply.response_code() == ResponseCode::NXDomain {
        return Ok(None);
    }
    let q = reply
        .query()
        .ok_or_else(|| invalid("missing recheck question"))?;
    let mut owner = q.name();
    let mut used = 0;
    let mut ips = Vec::new();
    // Require a single unambiguous IN CNAME path to the terminal RRset.
    // Unrelated answers, branching, mixed families and CNAME+address are invalid.
    for _ in 0..=16 {
        let mut next = None;
        for r in reply.answers().iter().filter(|r| r.name() == owner) {
            used += 1;
            if r.dns_class() != DNSClass::IN {
                return Err(invalid("invalid recheck class"));
            }
            match r.data() {
                RData::CNAME(c) if next.is_none() => next = Some(&c.0),
                RData::A(a) if q.query_type() == RecordType::A => ips.push(IpAddr::V4(a.0)),
                RData::AAAA(a) if q.query_type() == RecordType::AAAA => ips.push(IpAddr::V6(a.0)),
                _ => return Err(invalid("invalid recheck record")),
            }
        }
        if let Some(alias) = next {
            if !ips.is_empty() {
                return Err(invalid("conflicting recheck alias"));
            }
            owner = alias;
            continue;
        }
        if used != reply.answers().len() {
            return Err(invalid("unrelated recheck record"));
        }
        if ips.is_empty() {
            return Ok(None);
        }
        check_public_peers(&ips)?;
        if !ips.contains(&expected) {
            return Ok(None);
        }
        return Ok(reply
            .answers()
            .iter()
            .map(|r| Duration::from_secs(r.ttl().into()))
            .min());
    }
    Err(invalid("too many recheck aliases"))
}
