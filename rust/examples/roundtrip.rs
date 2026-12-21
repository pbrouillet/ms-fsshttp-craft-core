//! Rebuild a decoded binary Cell payload. No transport or authentication is used.
use craft_fsshttp::wire::{Message, MAX_BYTES};
use std::io::Read;
use std::{env, error, fs};

fn main() -> Result<(), Box<dyn error::Error>> {
    let args: Vec<_> = env::args_os().collect();
    let [_, input, output] = args.as_slice() else {
        return Err("Usage: roundtrip INPUT.bin OUTPUT.bin".into());
    };
    let mut bytes = Vec::new();
    fs::File::open(input)?
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    let message = Message::decode(&bytes)?;
    fs::write(output, message.encode()?)?;
    Ok(())
}
