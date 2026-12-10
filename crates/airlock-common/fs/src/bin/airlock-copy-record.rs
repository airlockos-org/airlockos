//! Replace one file durably from an activation script.

use airlock_fs::ParentSymlinks;
use std::{env, fs::File, io, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let [source, destination] = arguments.as_slice() else {
        return Err("usage: airlock-copy-record SOURCE DESTINATION".into());
    };
    let mut source = File::open(source)?;
    airlock_fs::replace(
        Path::new(destination),
        ParentSymlinks::Follow,
        source.metadata()?.permissions(),
        |file| {
            io::copy(&mut source, file)?;
            Ok(())
        },
        || Ok::<(), io::Error>(()),
    )?;
    Ok(())
}
