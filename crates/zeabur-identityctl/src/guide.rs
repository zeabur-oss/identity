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

/// The rules for every task, printed by `zeabur-identityctl guide`.
pub(crate) const RULES: &str = include_str!("guide/rules.md");

/// The version, the topics with one line each, and the rules.
pub(crate) fn index() -> String {
    let topics: Vec<String> = Topic::value_variants()
        .iter()
        .filter_map(ValueEnum::to_possible_value)
        .map(|value| {
            let help = value.get_help().map_or_default(ToString::to_string);
            format!("  {:<11} {help}", value.get_name())
        })
        .collect();
    format!(
        "zeabur-identityctl {}: install Zeabur Identity, configure kube-apiserver, and issue setup \
         links, invitations and OAuth clients, with the person's own kubeconfig.\n\nTopics \
         (zeabur-identityctl guide <topic>):\n{}\n\n{RULES}",
        env!("CARGO_PKG_VERSION"),
        topics.join("\n"),
    )
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use clap::error::ErrorKind;

    use super::*;
    use crate::cli::Cli;

    /// The `zeabur-identityctl` command lines in the fenced blocks of `text`, split into words:
    /// `\` continuations joined, a leading `sudo` and a trailing pipe or redirect left out.
    fn commands(text: &str) -> Vec<Vec<String>> {
        let mut found = Vec::new();
        let mut fenced = false;
        let mut pending = String::new();
        for line in text.lines().map(str::trim) {
            if line.starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if !fenced {
                continue;
            }
            if let Some(head) = line.strip_suffix('\\') {
                pending.push_str(head);
                continue;
            }
            pending.push_str(line);
            let full = std::mem::take(&mut pending);
            let full = full.strip_prefix("sudo ").unwrap_or(&full);
            if full.starts_with("zeabur-identityctl ") {
                let command = full.split(" | ").next().unwrap_or_default();
                let command = command.split(" > ").next().unwrap_or_default();
                found.push(words(command));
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

    /// Every `zeabur-identityctl` line in the guide parses, so the guide keeps up with the
    /// commands. A line without `--issuer` relies on `ZEABUR_IDENTITY_ISSUER`, which
    /// `guide install` exports first.
    #[test]
    fn every_command_in_the_guide_parses() {
        let texts = Topic::value_variants()
            .iter()
            .map(|topic| topic.text())
            .chain([RULES]);
        let found: Vec<_> = texts.flat_map(commands).collect();
        assert!(
            !found.is_empty(),
            "the guide shows zeabur-identityctl commands"
        );
        for mut args in found {
            let mut parsed = Cli::try_parse_from(&args);
            if let Err(error) = &parsed
                && error.kind() == ErrorKind::MissingRequiredArgument
            {
                args.extend(["--issuer".into(), "https://login.example.com".into()]);
                parsed = Cli::try_parse_from(&args);
            }
            if let Err(error) = parsed {
                assert_eq!(error.kind(), ErrorKind::DisplayVersion, "{args:?}: {error}");
            }
        }
    }

    #[test]
    fn continuations_sudo_pipes_and_redirects_are_one_command() {
        let text = "```sh\nsudo zeabur-identityctl crds \\\n  --namespace \"zeabur one\" | kubectl apply -f - > out.json\n```\n";
        assert_eq!(
            commands(text),
            [["zeabur-identityctl", "crds", "--namespace", "zeabur one"]]
        );
    }

    /// An unknown topic is an invalid command line, which exits 2 and lists the topics.
    #[test]
    fn an_unknown_topic_lists_the_topics() {
        let error = Cli::try_parse_from(["zeabur-identityctl", "guide", "nope"])
            .expect_err("nope is not a topic");
        assert_eq!(error.kind(), ErrorKind::InvalidValue);
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("setup-link"), "{error}");
    }

    #[test]
    fn the_index_lists_every_topic_and_the_rules() {
        let index = index();
        for topic in Topic::value_variants() {
            assert!(index.contains(&topic.name()), "{index}");
        }
        assert!(index.contains(RULES));
    }
}
