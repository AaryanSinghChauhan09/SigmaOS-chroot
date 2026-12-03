// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS Arch Chroot CLI

use sigmaos_chroot::{Chroot, Mount, MountType};
use std::process::exit;

fn usage() -> ! {
    eprintln!("usage: sigmaos-chroot <command> [args]");
    eprintln!("commands:");
    eprintln!("  create <path>");
    eprintln!("  add-mount <source> <target> <type>");
    eprintln!("  list-mounts");
    eprintln!("  mount-all");
    eprintln!("  unmount-all");
    eprintln!("  execute <command>");
    eprintln!("  path");
    exit(2);
}

fn parse_mount_type(s: &str) -> Result<MountType, String> {
    match s.to_lowercase().as_str() {
        "proc" => Ok(MountType::Proc),
        "sys" => Ok(MountType::Sys),
        "dev" => Ok(MountType::Dev),
        "devpts" => Ok(MountType::DevPts),
        "run" => Ok(MountType::Run),
        "bind" => Ok(MountType::Bind),
        other => Err(format!(
            "unknown mount type '{other}' (expected: proc, sys, dev, devpts, run, bind)"
        )),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let result: Result<(), String> = (|| {
        match args[0].as_str() {
            "create" => {
                if args.len() != 2 {
                    return Err("usage: sigmaos-chroot create <path>".into());
                }
                let c = Chroot::new(&args[1]).map_err(|e| e.to_string())?;
                let path = Chroot::state_path();
                c.save_to(&path)?;
                println!("created chroot for {}", args[1]);
            }
            "add-mount" => {
                if args.len() != 4 {
                    return Err("usage: sigmaos-chroot add-mount <source> <target> <type>".into());
                }
                let path = Chroot::state_path();
                let mut c = if path.exists() {
                    Chroot::load_from(&path).map_err(|e| e.to_string())?
                } else {
                    Chroot::new("/mnt").map_err(|e| e.to_string())?
                };
                c.add_mount(Mount {
                    source: args[1].clone(),
                    target: args[2].clone(),
                    mount_type: parse_mount_type(&args[3])?,
                    options: String::new(),
                });
                c.save_to(&path)?;
                println!("added mount: {} -> {}", args[1], args[2]);
            }
            "list-mounts" => {
                let path = Chroot::state_path();
                if path.exists() {
                    let c = Chroot::load_from(&path).map_err(|e| e.to_string())?;
                    for m in c.list_mounts() {
                        println!("{} -> {} ({:?})", m.source, m.target, m.mount_type);
                    }
                } else {
                    println!("no mounts configured");
                }
            }
            "mount-all" => {
                let path = Chroot::state_path();
                let c = Chroot::load_from(&path).map_err(|e| e.to_string())?;
                c.mount_all().map_err(|e| e.to_string())?;
                println!("mounted all filesystems");
            }
            "unmount-all" => {
                let path = Chroot::state_path();
                let c = Chroot::load_from(&path).map_err(|e| e.to_string())?;
                c.unmount_all().map_err(|e| e.to_string())?;
                println!("unmounted all filesystems");
            }
            "execute" => {
                if args.len() < 2 {
                    return Err("usage: sigmaos-chroot execute <program> [args...]".into());
                }
                let path = Chroot::state_path();
                let c = Chroot::load_from(&path).map_err(|e| e.to_string())?;
                // Pass argv verbatim — arguments containing spaces must not
                // be re-split downstream.
                c.execute(&args[1], &args[2..]).map_err(|e| e.to_string())?;
                println!("executed: {}", args[1..].join(" "));
            }
            "path" => {
                println!("{}", Chroot::state_path().display());
            }
            other => return Err(format!("unknown command: {other}")),
        }
        Ok(())
    })();
    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("sigmaos-chroot: {e}");
            if e.starts_with("unknown command") {
                usage();
            }
            exit(1);
        }
    }
}
