//! Generate man pages and shell completions into the given directory:
//! `<dir>/man/buildcrab.1` (+ subcommand pages) and
//! `<dir>/completions/{buildcrab.bash,_buildcrab,buildcrab.fish}`.
//! The supported completion shells are bash, zsh, and fish;
//! elvish and powershell completions are not generated.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use buildcrab::Cli;
use clap::CommandFactory;
use clap_complete::{generate_to, shells};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [out] = args.as_slice() else {
        eprintln!("usage: buildcrab-gen <output-dir>");
        return ExitCode::from(2);
    };
    if out.is_empty() || out.starts_with('-') {
        eprintln!("usage: buildcrab-gen <output-dir>");
        return ExitCode::from(2);
    }
    match generate(PathBuf::from(out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("buildcrab-gen: {e}");
            ExitCode::FAILURE
        }
    }
}

fn generate(out: PathBuf) -> std::io::Result<()> {
    let man_dir = out.join("man");
    let comp_dir = out.join("completions");
    fs::create_dir_all(&man_dir)?;
    fs::create_dir_all(&comp_dir)?;

    let cmd = Cli::command();
    let mut buf = Vec::new();
    clap_mangen::Man::new(cmd.clone()).render(&mut buf)?;
    fs::write(man_dir.join("buildcrab.1"), buf)?;
    for sub in cmd.get_subcommands() {
        let mut buf = Vec::new();
        // clap_mangen takes a 'static page name; the leak is
        // one short title per subcommand in a generator that
        // exits right after writing, so it is bounded by the
        // subcommand count and never grows at runtime.
        let title: &'static str =
            Box::leak(format!("buildcrab-{}", sub.get_name()).into_boxed_str());
        clap_mangen::Man::new(
            sub.clone()
                .name(title)
                // Synopsis is the real invocation (`buildcrab info`);
                // only the page name/title stays hyphenated.
                .bin_name(format!("buildcrab {}", sub.get_name()))
                .display_name(title)
                .version(env!("CARGO_PKG_VERSION"))
                .disable_version_flag(true),
        )
        .render(&mut buf)?;
        fs::write(man_dir.join(format!("buildcrab-{}.1", sub.get_name())), buf)?;
    }

    let mut cmd = cmd;
    generate_to(shells::Bash, &mut cmd, "buildcrab", &comp_dir)?;
    generate_to(shells::Zsh, &mut cmd, "buildcrab", &comp_dir)?;
    generate_to(shells::Fish, &mut cmd, "buildcrab", &comp_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use buildcrab::Cli;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
