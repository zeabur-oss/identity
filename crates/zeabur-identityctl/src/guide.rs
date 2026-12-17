//! `zeabur-identityctl guide`: the usage notes compiled into the binary, so they always match the
//! version that prints them.

use clap::ValueEnum;

/// A guide topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Topic {
    /// Install Zeabur Identity and configure kube-apiserver.
    Install,
    /// Invite a user and change an account type.
    Invite,
    /// Create the first admin or recover an account.
    #[value(name = "setup-link")]
    SetupLink,
    /// Register an OAuth client.
    Client,
    /// Output formats, error objects and exit codes.
    Output,
}

impl Topic {
    /// The topic's Markdown.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Self::Install => include_str!("guide/install.md"),
            Self::Invite => include_str!("guide/invite.md"),
            Self::SetupLink => include_str!("guide/setup-link.md"),
            Self::Client => include_str!("guide/client.md"),
            Self::Output => include_str!("guide/output.md"),
        }
    }

    /// The topic's name on the command line.
    pub(crate) fn name(self) -> String {
        self.to_possible_value()
            .map_or_else(String::new, |value| value.get_name().to_owned())
    }
}

/// What `guide` prints without a topic.
pub(crate) fn overview() -> String {
    let topics = Topic::value_variants()
        .iter()
        .map(|topic| {
            let about = topic
                .to_possible_value()
                .and_then(|value| value.get_help().map(ToString::to_string))
                .unwrap_or_default();
            format!("  {:<11} {about}", topic.name())
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "zeabur-identityctl {} administers Zeabur Identity with your own kubeconfig: install \
         manifests, kube-apiserver configuration, setup links, invitations and OAuth clients.\n\n\
         Topics (run `zeabur-identityctl guide <topic>`):\n{topics}\n\n\
         Rules:\n\
         - It uses the person's own kubeconfig, which needs admin rights.\n\
         - Show the person each object before `kubectl apply`.\n\
         - A setup or invitation link is for the person to open on their own device. Never open \
         it. Never paste it anywhere except to the person.\n\
         - A confidential client's secret is printed once. Never echo it again.\n\
         - The command never prompts. A missing value is an error that names the flag.",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use clap::error::ErrorKind;

    use super::*;
    use crate::cli::Cli;

    /// The command lines in a topic's `sh` blocks, with `\` continuations joined and a trailing
    /// `| kubectl …` pipe or `> file` redirect removed.
    fn commands(markdown: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut in_sh = false;
        let mut pending = String::new();
        for line in markdown.lines() {
            if line.starts_with("```") {
                in_sh = line == "```sh";
                continue;
            }
            if !in_sh {
                continue;
            }
            if let Some(joined) = line.strip_suffix('\\') {
                pending.push_str(joined);
                continue;
            }
            pending.push_str(line);
            let full = std::mem::take(&mut pending);
            if full.starts_with("zeabur-identityctl ") {
                let command = full.split(" | ").next().unwrap_or_default();
                let command = command.split(" > ").next().unwrap_or_default();
                found.push(command.to_owned());
            }
        }
        found
    }

    /// Splits on spaces, keeping double-quoted words whole.
    fn words(command: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut word = String::new();
        let mut quoted = false;
        for ch in command.chars() {
            match ch {
                '"' => quoted = !quoted,
                ' ' if !quoted => words.push(std::mem::take(&mut word)),
                _ => word.push(ch),
            }
        }
        words.push(word);
        words.retain(|word| !word.is_empty());
        words
    }

    #[test]
    fn every_command_in_every_topic_parses() {
        for topic in Topic::value_variants() {
            let found = commands(topic.text());
            assert!(!found.is_empty(), "topic {} has no command", topic.name());
            for command in found {
                let mut args = words(&command);
                let mut parsed = Cli::try_parse_from(&args);
                if let Err(error) = &parsed
                    && error.kind() == ErrorKind::MissingRequiredArgument
                {
                    args.extend(["--issuer".into(), "https://login.example.com".into()]);
                    parsed = Cli::try_parse_from(&args);
                }
                assert!(
                    parsed.is_ok(),
                    "topic {}: `{command}`: {:?}",
                    topic.name(),
                    parsed.err()
                );
            }
        }
    }

    #[test]
    fn the_overview_lists_every_topic_and_the_rules() {
        let overview = overview();
        for topic in Topic::value_variants() {
            assert!(overview.contains(&topic.name()), "{overview}");
        }
        assert!(overview.contains("Never open it"));
        assert!(overview.contains("printed once"));
    }
}
