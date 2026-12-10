//! Removes every row whose query name is a domain or one of its subdomains from
//! TelltaleDNS query-log segments (format version 1, TelltaleDNS 0.11.0).
//!
//! The kept rows are re-encoded column by column with the same layout the
//! writer uses: block boundaries, row order and the segment header (node, hour,
//! part) are kept; the name and client dictionaries are rebuilt from the kept
//! rows only, so a removed name leaves no trace in the file.
//!
//! Usage:
//!   qlog-scrub scan <domain> <dir>            list matching files and row counts
//!   qlog-scrub rewrite <domain> <dir>         rewrite matching files in place
//!   qlog-scrub find <text> <dir>              list names containing <text>
//!   qlog-scrub roundtrip <dir>                re-encode every file with no filter
//!                                             and compare (checks the encoder)

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use telltale_store::qlog::format::{
    self, BlockHeader, COLUMNS, Col, NameFilter, SegmentHeader,
};
use telltale_store::qlog::reader::{Columns, Segment, read_all};

const NCOL: usize = COLUMNS.len();

/// One decoded row: every column's raw value, with its name and client resolved.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Row {
    cols: [u64; NCOL],
    name: Vec<u8>,
    client: [u8; 16],
}

/// A decoded segment: its header and its rows, block by block.
struct Decoded {
    header: SegmentHeader,
    blocks: Vec<Vec<Row>>,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// The labels of a wire-format name, lowercased.
fn labels(wire: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < wire.len() {
        let len = usize::from(wire[i]);
        if len == 0 {
            break;
        }
        let l = wire.get(i + 1..i + 1 + len)?;
        out.push(l.to_ascii_lowercase());
        i += 1 + len;
    }
    Some(out)
}

/// True when `wire` is `domain` or a name under it.
fn matches(wire: &[u8], domain: &[Vec<u8>]) -> bool {
    match labels(wire) {
        Some(l) => l.len() >= domain.len() && l[l.len() - domain.len()..] == *domain,
        None => false,
    }
}

fn decode(path: &Path) -> io::Result<Decoded> {
    let mut seg = Segment::open(path)?;
    let header = seg.header;
    let dict = seg.dictionary()?;
    let mut blocks = Vec::with_capacity(seg.blocks.len());
    for i in 0..seg.blocks.len() {
        let n = seg.blocks[i].1.rows as usize;
        let mut cols = Columns::new(n);
        seg.load(i, &mut cols, &COLUMNS)?;
        let mut rows = Vec::with_capacity(n);
        for r in 0..n {
            let mut v = [0u64; NCOL];
            for (k, col) in COLUMNS.iter().enumerate() {
                v[k] = cols.get(*col, r);
            }
            let name = dict
                .name(usize::try_from(v[Col::NameId as usize]).unwrap_or(usize::MAX))
                .ok_or_else(|| invalid("name id out of range"))?
                .to_vec();
            let client = *dict
                .clients
                .get(usize::try_from(v[Col::ClientId as usize]).unwrap_or(usize::MAX))
                .ok_or_else(|| invalid("client id out of range"))?;
            // Absolute time; re-based on the new block's minimum when encoded.
            v[Col::Ts as usize] += seg.blocks[i].1.min_ts;
            rows.push(Row { cols: v, name, client });
        }
        blocks.push(rows);
    }
    Ok(Decoded { header, blocks })
}

fn put_col(out: &mut Vec<u8>, col: Col, v: u64) {
    if col.is_byte() {
        out.push(u8::try_from(v).unwrap_or(u8::MAX));
    } else {
        format::put_varint(out, v);
    }
}

/// Encodes a segment the way the 0.11.0 writer does (header, blocks, footer).
fn encode(header: SegmentHeader, blocks: &[Vec<Row>]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    header.write(&mut out);
    let mut names: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut clients: HashMap<[u8; 16], u64> = HashMap::new();
    let mut name_keys = Vec::new();
    let mut index = Vec::new();
    for rows in blocks.iter().filter(|b| !b.is_empty()) {
        let mut h = BlockHeader::empty();
        h.rows = u32::try_from(rows.len()).map_err(|_| invalid("rows"))?;
        let mut new_names: Vec<&[u8]> = Vec::new();
        let mut new_clients: Vec<[u8; 16]> = Vec::new();
        let mut ids = Vec::with_capacity(rows.len());
        for r in rows {
            let next = names.len() as u64;
            let nid = *names.entry(r.name.clone()).or_insert_with(|| {
                new_names.push(&r.name);
                name_keys.push(format::name_key(&r.name));
                next
            });
            let next = clients.len() as u64;
            let cid = *clients.entry(r.client).or_insert_with(|| {
                new_clients.push(r.client);
                next
            });
            ids.push((nid, cid));
            let ts = r.cols[Col::Ts as usize];
            h.min_ts = h.min_ts.min(ts);
            h.max_ts = h.max_ts.max(ts);
            h.status_mask |= 1 << (r.cols[Col::Status as usize] as u32 & 31);
            let rc = r.cols[Col::Rcode as usize];
            h.rcode_mask |= 1 << match rc {
                0..=15 => rc as u32,
                0xFF => 17,
                _ => 16,
            };
            h.max_total_us = h
                .max_total_us
                .max(u32::try_from(r.cols[Col::TotalUs as usize]).unwrap_or(u32::MAX));
            h.bloom_insert(format::name_key(&r.name));
            h.bloom_insert(format::client_key(&r.client));
        }
        h.new_names = u32::try_from(new_names.len()).map_err(|_| invalid("names"))?;
        h.new_clients = u32::try_from(new_clients.len()).map_err(|_| invalid("clients"))?;
        let mut body = Vec::new();
        let mut k = 0;
        let mut add = |raw: &[u8], body: &mut Vec<u8>, h: &mut BlockHeader| -> io::Result<()> {
            let frame = format::deflate(raw)?;
            h.sections[k] = (
                u32::try_from(frame.len()).map_err(|_| invalid("frame"))?,
                format::checksum(&frame),
            );
            k += 1;
            body.extend_from_slice(&frame);
            Ok(())
        };
        let mut raw = Vec::new();
        for n in &new_names {
            raw.push(u8::try_from(n.len()).map_err(|_| invalid("name length"))?);
            raw.extend_from_slice(n);
        }
        add(&raw, &mut body, &mut h)?;
        raw.clear();
        for c in &new_clients {
            raw.extend_from_slice(c);
        }
        add(&raw, &mut body, &mut h)?;
        for col in COLUMNS {
            raw.clear();
            for (r, (nid, cid)) in rows.iter().zip(&ids) {
                let v = match col {
                    Col::Ts => r.cols[Col::Ts as usize] - h.min_ts,
                    Col::NameId => *nid,
                    Col::ClientId => *cid,
                    c => r.cols[c as usize],
                };
                put_col(&mut raw, col, v);
            }
            add(&raw, &mut body, &mut h)?;
        }
        h.body_len = u32::try_from(body.len()).map_err(|_| invalid("body"))?;
        index.push((out.len() as u64, h.clone()));
        h.write(&mut out);
        out.extend_from_slice(&body);
    }
    let at = out.len() as u64;
    format::write_footer(&index, &NameFilter::build(&name_keys), &mut out, at);
    Ok(out)
}

fn segments(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() {
            segments(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "seg") {
            out.push(p);
        }
    }
    Ok(())
}

/// Checks `bytes` decodes to exactly `want` (via a temporary file, as the server reads it).
fn check(bytes: &[u8], want: &Decoded, tmp: &Path) -> io::Result<()> {
    read_all(bytes).ok_or_else(|| invalid("re-encoded segment does not parse"))?;
    fs::write(tmp, bytes)?;
    let got = decode(tmp);
    fs::remove_file(tmp)?;
    let got = got?;
    let flat = |d: &Decoded| d.blocks.iter().flatten().cloned().collect::<Vec<_>>();
    // Row values compare with resolved names and clients (IDs may be renumbered).
    let strip = |mut v: Vec<Row>| {
        for r in &mut v {
            r.cols[Col::NameId as usize] = 0;
            r.cols[Col::ClientId as usize] = 0;
        }
        v
    };
    if got.header != want.header || strip(flat(&got)) != strip(flat(want)) {
        return Err(invalid("re-encoded segment differs from the rows it should hold"));
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("find") && args.len() == 4 {
        return find(&args[2], Path::new(&args[3]));
    }
    let (mode, domain, dir) = match args.get(1).map(String::as_str) {
        Some("roundtrip") if args.len() == 3 => ("roundtrip", None, &args[2]),
        Some(m @ ("scan" | "rewrite")) if args.len() == 4 => (m, Some(&args[2]), &args[3]),
        _ => {
            eprintln!("usage: qlog-scrub scan|rewrite <domain> <dir> | roundtrip <dir>");
            std::process::exit(2);
        }
    };
    let domain: Vec<Vec<u8>> = domain
        .map(|d| {
            d.trim_end_matches('.')
                .split('.')
                .map(|l| l.to_ascii_lowercase().into_bytes())
                .collect()
        })
        .unwrap_or_default();
    let mut files = Vec::new();
    segments(Path::new(dir), &mut files)?;
    files.sort();
    let (mut hit_files, mut hit_rows, mut kept_rows, mut failed) = (0, 0usize, 0usize, 0);
    for path in &files {
        let d = match decode(path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("SKIP {}: {e}", path.display());
                failed += 1;
                continue;
            }
        };
        let tmp = path.with_extension("seg.scrub-tmp");
        if mode == "roundtrip" {
            let bytes = encode(d.header, &d.blocks)?;
            if let Err(e) = check(&bytes, &d, &tmp) {
                eprintln!("FAIL {}: {e}", path.display());
                failed += 1;
            }
            continue;
        }
        let n: usize = d
            .blocks
            .iter()
            .flatten()
            .filter(|r| matches(&r.name, &domain))
            .count();
        if n == 0 {
            continue;
        }
        let total: usize = d.blocks.iter().map(Vec::len).sum();
        hit_files += 1;
        hit_rows += n;
        kept_rows += total - n;
        println!("{} {n} of {total} rows", path.display());
        if mode != "rewrite" {
            continue;
        }
        let kept = Decoded {
            header: d.header,
            blocks: d
                .blocks
                .iter()
                .map(|b| b.iter().filter(|r| !matches(&r.name, &domain)).cloned().collect())
                .collect(),
        };
        if kept.blocks.iter().all(Vec::is_empty) {
            fs::remove_file(path)?;
            println!("  removed (no other rows)");
            continue;
        }
        let bytes = encode(kept.header, &kept.blocks)?;
        check(&bytes, &kept, &tmp)?;
        let perms = fs::metadata(path)?.permissions();
        fs::write(&tmp, &bytes)?;
        fs::set_permissions(&tmp, perms)?;
        fs::File::open(&tmp)?.sync_all()?;
        fs::rename(&tmp, path)?;
        println!("  rewritten");
    }
    println!(
        "{} files read, {failed} failed; matching: {hit_files} files, {hit_rows} rows removed{}, {kept_rows} other rows in them",
        files.len(),
        if mode == "rewrite" { "" } else { " (dry run)" },
    );
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// Prints every distinct name containing `needle` (case-insensitive) with its row count.
fn find(needle: &str, dir: &Path) -> io::Result<()> {
    let needle = needle.to_ascii_lowercase();
    let mut files = Vec::new();
    segments(dir, &mut files)?;
    let mut hits: HashMap<String, usize> = HashMap::new();
    for path in &files {
        let d = decode(path)?;
        for r in d.blocks.iter().flatten() {
            let name = labels(&r.name)
                .unwrap_or_default()
                .iter()
                .map(|l| String::from_utf8_lossy(l).into_owned())
                .collect::<Vec<_>>()
                .join(".");
            if name.contains(&needle) {
                *hits.entry(name).or_default() += 1;
            }
        }
    }
    let mut hits: Vec<_> = hits.into_iter().collect();
    hits.sort();
    for (name, n) in &hits {
        println!("{n}\t{name}");
    }
    println!("{} files read, {} names match", files.len(), hits.len());
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(name: &str) -> Vec<u8> {
        let mut w = Vec::new();
        for l in name.split('.') {
            w.push(l.len() as u8);
            w.extend_from_slice(l.as_bytes());
        }
        w.push(0);
        w
    }

    fn dom(d: &str) -> Vec<Vec<u8>> {
        d.split('.').map(|l| l.as_bytes().to_vec()).collect()
    }

    #[test]
    fn matches_domain_and_subdomains_only() {
        let d = dom("tracker.test");
        assert!(matches(&wire("tracker.test"), &d));
        assert!(matches(&wire("api.Tracker.test"), &d));
        assert!(!matches(&wire("nottracker.test"), &d));
        assert!(!matches(&wire("tracker.test.evil.org"), &d));
        assert!(!matches(&wire("com"), &d));
    }

    fn row(ts: u64, name: &str, ip: u8) -> Row {
        let mut cols = [0u64; NCOL];
        cols[Col::Ts as usize] = ts;
        cols[Col::Status as usize] = 2;
        cols[Col::Rcode as usize] = if ip % 2 == 0 { 0xFF } else { 3 };
        cols[Col::TotalUs as usize] = 1000 + ts % 7;
        cols[Col::Qtype as usize] = 1;
        let mut client = [0u8; 16];
        client[15] = ip;
        Row { cols, name: wire(name), client }
    }

    #[test]
    fn rewrite_drops_rows_and_their_names() {
        let dir = std::env::temp_dir().join(format!("qlog-scrub-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let header = SegmentHeader { node: 7, hour: 493_000, part: 3 };
        let blocks = vec![
            vec![row(10, "a.example", 1), row(11, "x.tracker.test", 2), row(12, "b.example", 3)],
            vec![row(20, "tracker.test", 4)],
            vec![row(30, "a.example", 1), row(31, "c.example", 2)],
        ];
        let orig = Decoded { header, blocks: blocks.clone() };
        let bytes = encode(header, &blocks).unwrap();
        check(&bytes, &orig, &dir.join("a.tmp")).unwrap();

        let d = dom("tracker.test");
        let kept: Vec<Vec<Row>> = blocks
            .iter()
            .map(|b| b.iter().filter(|r| !matches(&r.name, &d)).cloned().collect())
            .collect();
        let bytes = encode(header, &kept).unwrap();
        let path = dir.join("00-7-3.seg");
        fs::write(&path, &bytes).unwrap();
        let got = decode(&path).unwrap();
        assert_eq!(got.header, header);
        assert_eq!(got.blocks.len(), 2, "the emptied block is dropped");
        assert_eq!(got.blocks.iter().flatten().count(), 4);
        assert!(!bytes.windows(7).any(|w| w == b"tracker"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
