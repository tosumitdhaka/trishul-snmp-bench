//! Independent finite SNMPv2c loopback fixture. std only; no SNMP implementation under test.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, BufRead, Write};
use std::net::UdpSocket;
use std::ops::Bound::{Excluded, Unbounded};
use std::time::{Duration, Instant};

type Rows = BTreeMap<Vec<u32>, i32>;

fn tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(tag);
    if payload.len() < 128 {
        out.push(payload.len() as u8);
    } else {
        let len_bytes = payload.len().to_be_bytes();
        let start = len_bytes.iter().position(|&b| b != 0).unwrap_or(0);
        out.push(0x80 + (len_bytes.len() - start) as u8);
        out.extend_from_slice(&len_bytes[start..]);
    }
    out.extend_from_slice(payload);
    out
}

fn parts(mut bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, ()> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 2 {
            return Err(());
        }
        let tag = bytes[0];
        let mut len = bytes[1] as usize;
        bytes = &bytes[2..];
        if len >= 128 {
            let count = len - 128;
            if count == 0 || count > 3 || bytes.len() < count {
                return Err(());
            }
            len = 0;
            for &b in &bytes[..count] {
                len = len * 256 + b as usize;
            }
            bytes = &bytes[count..];
        }
        if len > bytes.len() {
            return Err(());
        }
        out.push((tag, &bytes[..len]));
        bytes = &bytes[len..];
    }
    Ok(out)
}

fn integer(value: i32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 3
        && ((bytes[start] == 0 && bytes[start + 1] < 128)
            || (bytes[start] == 255 && bytes[start + 1] >= 128))
    {
        start += 1;
    }
    tlv(2, &bytes[start..])
}

fn decode_oid(bytes: &[u8]) -> Result<Vec<u32>, ()> {
    let mut arcs = Vec::new();
    let mut acc = 0u32;
    for &b in bytes {
        acc = acc
            .checked_mul(128)
            .and_then(|x| x.checked_add((b & 127) as u32))
            .ok_or(())?;
        if b & 128 == 0 {
            arcs.push(acc);
            acc = 0;
        }
    }
    if arcs.first() != Some(&43) || bytes.last().ok_or(())? & 128 != 0 {
        return Err(());
    }
    arcs[0] = 3;
    arcs.insert(0, 1);
    Ok(arcs)
}

fn encode_oid_tlv(arcs: &[u32]) -> Vec<u8> {
    let mut body = vec![43];
    for &val in &arcs[2..] {
        let mut n = val;
        let mut sub = vec![(n & 127) as u8];
        n >>= 7;
        while n != 0 {
            sub.push(128 | (n & 127) as u8);
            n >>= 7;
        }
        body.extend(sub.iter().rev());
    }
    tlv(6, &body)
}

fn build_rows() -> Rows {
    let mut rows = Rows::new();
    let root = [1u32, 3, 6, 1, 4, 1, 32473, 11];
    let mut put = |suffix: &[u32], val: i32| {
        let mut key = root.to_vec();
        key.extend_from_slice(suffix);
        rows.insert(key, val);
    };
    for (tbl, count) in [(1u32, 16u32), (3, 256)] {
        for i in 1..=count {
            put(&[tbl, i], i as i32 - 9);
        }
    }
    let mut idx = 0i32;
    for col in [1u32, 4, 17] {
        for i in 1..=8u32 {
            idx += 1;
            put(&[2, col, i * (col + 2) * 127], idx - 9);
        }
    }
    for i in 1..=8u32 {
        put(&[4, i], -99);
    }
    for (branch, width, depth) in [(8u32, 1u32, 500u32), (9, 32, 20)] {
        for t in 0..width {
            for j in 0..depth {
                put(&[branch, t + 1, j + 1], (t * depth + j) as i32 - 340);
            }
        }
    }
    rows
}

fn build_response(bytes: &[u8], rows: &Rows) -> Result<Vec<u8>, ()> {
    let outer = parts(bytes)?;
    let [(48, body)] = outer.as_slice() else {
        return Err(());
    };
    let message = parts(body)?;
    let [(2, [1]), (4, community), (tag, pdu)] = message.as_slice() else {
        return Err(());
    };
    if *community != b"fixture" {
        return Err(());
    }
    let fields = parts(pdu)?;
    let [(2, rid), (2, [0]), (2, [rep]), (48, vbs)] = fields.as_slice() else {
        return Err(());
    };
    let mut encoded_vbs = Vec::new();
    for (seq_tag, raw_vb) in parts(vbs)? {
        if seq_tag != 48 {
            return Err(());
        }
        let binding = parts(raw_vb)?;
        let [(6, raw_oid), (5, [])] = binding.as_slice() else {
            return Err(());
        };
        let key = decode_oid(raw_oid)?;
        let found: Vec<_> = match (*tag, *rep) {
            (160, 0) => vec![rows.get_key_value(&key).ok_or(())?],
            (161, 0) | (165, 8) => rows
                .range((Excluded(key), Unbounded))
                .take(if *tag == 161 { 1 } else { 8 })
                .collect(),
            _ => return Err(()),
        };
        if found.is_empty() {
            return Err(());
        }
        for (k, v) in found {
            let mut pair = encode_oid_tlv(k);
            pair.extend(integer(*v));
            encoded_vbs.extend(tlv(48, &pair));
        }
    }
    let mut resp_pdu = tlv(2, rid);
    resp_pdu.extend(integer(0));
    resp_pdu.extend(integer(0));
    resp_pdu.extend(tlv(48, &encoded_vbs));
    let mut msg = integer(1);
    msg.extend(tlv(4, b"fixture"));
    msg.extend(tlv(162, &resp_pdu));
    Ok(tlv(48, &msg))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn quiet_by(mut recv: impl FnMut(Duration) -> io::Result<bool>) -> io::Result<usize> {
    let deadline = Instant::now() + Duration::from_millis(25);
    let mut seen = 0usize;
    while seen < 16 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !recv(left)? {
            break;
        }
        seen += 1;
    }
    Ok(seen)
}

fn report_quiet(count: usize) -> io::Result<()> {
    println!(
        "{{\"window_ms\":25,\"extra\":{},\"limited\":{}}}",
        count,
        count == 16
    );
    io::stdout().flush()
}

fn check_quiet(sock: &UdpSocket) -> io::Result<()> {
    let mut buf = [0u8; 65535];
    let count = quiet_by(|wait| {
        sock.set_read_timeout(Some(wait))?;
        match sock.recv_from(&mut buf) {
            Ok(_) => Ok(true),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    })?;
    sock.set_read_timeout(Some(Duration::from_secs(4)))?;
    report_quiet(count)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("--quiet-selftest") {
        let mut extra = Some(());
        let count = quiet_by(|_| Ok(extra.take().is_some()))?;
        report_quiet(count)?;
        return Ok(());
    }
    let data = build_rows();
    if std::env::args().nth(1).as_deref() == Some("--vectors") {
        for line in io::stdin().lock().lines().take(4096) {
            let line = line?;
            if line.len() > 65534 || line.len() % 2 != 0 {
                return Err("vector size".into());
            }
            let msg: Result<Vec<_>, _> = (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16))
                .collect();
            let reply = build_response(&msg?, &data).map_err(|_| "fixture request")?;
            println!("{}", to_hex(&reply));
        }
        return Ok(());
    }
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(4)))?;
    let guard = Vec::<u8>::new().try_reserve_exact(1usize << 30).is_err();
    if !guard {
        return Err("cap missing".into());
    }
    println!(
        "{{\"port\":{},\"reserve_1g_failed\":true}}",
        sock.local_addr()?.port()
    );
    io::stdout().flush()?;

    let mut kept = Vec::new();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let cmd = line.trim_matches('"');
        if let Some(count_str) = cmd.strip_prefix("begin:") {
            let count: usize = count_str.parse()?;
            if count == 0 || count > 8192 || !kept.is_empty() {
                return Err("budget/phase".into());
            }
            kept.reserve(count);
            check_quiet(&sock)?;
            let mut buf = [0u8; 65535];
            let mut used = 0usize;
            for _ in 0..count {
                let (sz, peer) = sock.recv_from(&mut buf)?;
                if !peer.ip().is_loopback() {
                    return Err("local only".into());
                }
                let reply = build_response(&buf[..sz], &data).map_err(|_| "nonfixture request")?;
                if sock.send_to(&reply, peer)? != reply.len() {
                    return Err("send".into());
                }
                used += sz + reply.len();
                if used > 12 << 20 {
                    return Err("capture budget".into());
                }
                kept.push((peer.port(), buf[..sz].to_vec(), reply));
            }
        } else if cmd == "end" {
            println!("\"stop-clock\"");
            io::stdout().flush()?;
        } else if cmd == "dump" {
            check_quiet(&sock)?;
            for (port, req, resp) in kept.drain(..) {
                println!("[{},\"{}\",\"{}\"]", port, to_hex(&req), to_hex(&resp));
            }
            println!("\"done\"");
            io::stdout().flush()?;
        } else if cmd == "stop" {
            if !kept.is_empty() {
                return Err("unfinished phase".into());
            }
            check_quiet(&sock)?;
            return Ok(());
        } else {
            return Err("command".into());
        }
    }
    Ok(())
}
