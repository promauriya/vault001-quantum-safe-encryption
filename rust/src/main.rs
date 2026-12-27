use std::io::Write;
use std::path::Path;

fn run(a: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    match a {
        ["keygen", path] => {
            writeln!(vault001::create_private(Path::new(path))?, "{}", vault001::generate_key()?)?;
            println!("Key saved to {path}. Back it up: without it, your files cannot be recovered.");
        }
        ["encrypt", key, input, rest @ ..] if rest.len() < 2 => {
            let output = rest.first().map_or(format!("{input}.vault"), |s| s.to_string());
            vault001::encrypt_file(&std::fs::read_to_string(key)?, Path::new(input), Path::new(&output))?;
        }
        ["decrypt", key, input, rest @ ..] if rest.len() < 2 => {
            let output = match (rest.first(), input.strip_suffix(".vault")) {
                (Some(s), _) => s.to_string(),
                (None, Some(s)) => s.to_string(),
                (None, None) => format!("{input}.decrypted"),
            };
            vault001::decrypt_file(&std::fs::read_to_string(key)?, Path::new(input), Path::new(&output))?;
        }
        _ => return Err("Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]".into()),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
