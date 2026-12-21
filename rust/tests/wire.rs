use craft_fsshttp::wire::{
    read_compact, write_compact, Action, ErrorKind, Frame, Message, MessageKind, Width, MAX_BYTES,
    MAX_DEPTH, MAX_FRAMES,
};
use std::{fmt::Write, fs, path::Path};

#[test]
fn conformance_corpus() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let manifest = fs::read_to_string(root.join("manifest.tsv")).unwrap();
    let mut counts = (0, 0);
    for line in manifest.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let path = row[0];
        assert_eq!(row[4].len() % 2, 0);
        let raw: Vec<u8> = row[4]
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(raw.len(), row[2].parse::<usize>().unwrap(), "{path}");
        let result = Message::decode(&raw);
        match row[1] {
            "reject" => {
                let err = result.expect_err(path);
                assert!(err.offset <= raw.len(), "{path}: {err}");
                counts.1 += 1;
            }
            "accept" => {
                let message = result.expect(path);
                assert_eq!(message.encode().expect(path), raw, "{path}");
                let mut trace = String::from("offset\tdepth\taction\ttype_hex\tinline_bytes\n");
                for f in &message.frames {
                    let action = match f.action {
                        Action::Open => "open",
                        Action::Item => "item",
                        Action::End => "end",
                    };
                    writeln!(
                        trace,
                        "{}\t{}\t{}\t{:03x}\t{}",
                        f.offset,
                        f.depth,
                        action,
                        f.tag,
                        f.payload.len()
                    )
                    .unwrap();
                }
                let expected = fs::read_to_string(root.join(row[5])).unwrap();
                assert_eq!(trace, expected.replace("\r\n", "\n"), "{path}");
                counts.0 += 1;
            }
            other => panic!("unexpected case: {other}"),
        }
    }
    assert_eq!(counts, (2, 342));
}

#[test]
fn compact_boundaries_and_short_reads() {
    let mut cases = vec![(0, 1), (1, 1), (u64::MAX, 9)];
    for n in 1..=7 {
        let boundary = 1u64 << (7 * n);
        cases.push((boundary - 1, n));
        cases.push((boundary, if n == 7 { 9 } else { n + 1 }));
    }
    for (value, size) in cases {
        let mut bytes = Vec::new();
        write_compact(value, &mut bytes);
        assert_eq!(bytes.len(), size);
        for prefix in 0..size {
            assert_eq!(
                read_compact(&bytes[..prefix]).unwrap_err().kind,
                ErrorKind::Truncated
            );
        }
        bytes.push(0xfa);
        assert_eq!(read_compact(&bytes).unwrap(), (value, size));
    }
    assert_eq!(read_compact(&[0x03]).unwrap(), (1, 1));
    assert_eq!(read_compact(&[0x02, 0x02]).unwrap(), (128, 2));
    assert_eq!(read_compact(&[0x04, 0, 0x02]).unwrap(), (16384, 3));
    for bytes in [&[1][..], &[2, 0], &[0x80, 1, 0, 0, 0, 0, 0, 0, 0]] {
        assert_eq!(
            read_compact(bytes).unwrap_err().kind,
            ErrorKind::NonCanonical
        );
    }
}

fn response<'a>(item: Frame<'a>) -> Message<'a> {
    Message {
        version: 14,
        kind: MessageKind::Response,
        frames: vec![
            Frame::new(Action::Open, 0x62, Width::Long, &[0]),
            item,
            Frame::new(Action::End, 0x62, Width::Long, &[]),
        ],
    }
}

#[test]
fn rebuild_response_and_extended_lengths() {
    for n in [0, 127, 128, 32766, 32767, 32768, 65536] {
        let data = vec![0x5a; n];
        let mut msg = response(Frame::new(Action::Item, 0x3fff, Width::Long, &data));
        let raw = msg.encode().unwrap();
        assert_eq!(&raw[0..4], &[14, 0, 11, 0]);
        assert_eq!(&raw[4..12], &[0x9d, 0xcf, 0x29, 0xf3, 0x39, 0x94, 6, 0x9b]);
        let parsed = Message::decode(&raw).unwrap();
        assert_eq!(parsed.kind, MessageKind::Response);
        assert_eq!(parsed.frames[1].payload, data);
        assert_eq!(parsed.encode().unwrap(), raw);
        msg.frames[1].width = Width::Short;
        assert_eq!(msg.encode().unwrap_err().kind, ErrorKind::InvalidHeader);
        msg.frames[1].tag = 63;
        assert_eq!(msg.encode().is_ok(), n <= 127);
    }
}

#[test]
fn malformed_lengths_and_structure() {
    let mut msg = response(Frame::new(Action::Item, 1, Width::Long, &[]));
    let mut raw = msg.encode().unwrap();
    // Replace item length with the 15-bit sentinel, then force u64::MAX.
    raw.truncate(21);
    raw[19..21].copy_from_slice(&0xfffe_u16.to_le_bytes());
    write_compact(u64::MAX, &mut raw);
    let error = Message::decode(&raw).unwrap_err();
    assert_eq!((error.kind, error.offset), (ErrorKind::LimitExceeded, 21));
    raw.truncate(21);
    raw.push(3);
    assert_eq!(
        Message::decode(&raw).unwrap_err().kind,
        ErrorKind::NonCanonical
    );
    msg.frames[2].tag = 2;
    assert_eq!(msg.encode().unwrap_err().kind, ErrorKind::MismatchedEnd);
    msg.frames[2].tag = 0x62;
    msg.frames[2].payload = &[1];
    assert_eq!(msg.encode().unwrap_err().kind, ErrorKind::InvalidHeader);
    msg.frames[2].payload = &[];
    msg.kind = MessageKind::Request;
    assert_eq!(msg.encode().unwrap_err().kind, ErrorKind::InvalidRoot);
}

#[test]
fn parser_budgets_are_enforced() {
    let mut prefix = response(Frame::new(Action::Item, 1, Width::Long, &[]))
        .encode()
        .unwrap();
    prefix.truncate(17);
    for (header, count) in [([0x0c, 0], MAX_DEPTH), ([8, 0], MAX_FRAMES)] {
        let mut raw = prefix.clone();
        raw.extend(header.repeat(count));
        assert_eq!(
            Message::decode(&raw).unwrap_err().kind,
            ErrorKind::LimitExceeded
        );
    }
    assert_eq!(
        Message::decode(&vec![0; MAX_BYTES + 1]).unwrap_err().kind,
        ErrorKind::LimitExceeded
    );
}
