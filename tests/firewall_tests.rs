use anyhow::Result;
use ssh_knock::config::{AddressFamily, FirewallBackend};
use ssh_knock::firewall::{
    CommandRunner, CommandSpec, CommandStatus, Firewall, SystemCommandRunner,
};
use std::cell::{Cell, RefCell};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Default)]
struct RecordingRunner {
    commands: RefCell<Vec<CommandSpec>>,
    check_statuses: RefCell<Vec<CommandStatus>>,
    check_index: Cell<usize>,
}

impl RecordingRunner {
    fn with_check_statuses(check_statuses: Vec<CommandStatus>) -> Self {
        Self {
            commands: RefCell::new(Vec::new()),
            check_statuses: RefCell::new(check_statuses),
            check_index: Cell::new(0),
        }
    }
}

impl CommandRunner for RecordingRunner {
    fn run_status(&self, spec: &CommandSpec) -> Result<CommandStatus> {
        self.commands.borrow_mut().push(spec.clone());
        if spec.args.first().is_some_and(|arg| arg == "-C") {
            let index = self.check_index.get();
            self.check_index.set(index + 1);
            let statuses = self.check_statuses.borrow();
            if let Some(status) = statuses.get(index) {
                return Ok(status.clone());
            }
            return Ok(CommandStatus {
                success: false,
                code: Some(1),
                diagnostics: "rule is absent".to_string(),
            });
        }
        Ok(CommandStatus {
            success: true,
            code: Some(0),
            diagnostics: String::new(),
        })
    }
}

fn command_status(success: bool, code: i32, diagnostics: &str) -> CommandStatus {
    CommandStatus {
        success,
        code: Some(code),
        diagnostics: diagnostics.to_string(),
    }
}

#[cfg(unix)]
#[test]
fn system_runner_reports_status_stdout_and_stderr_because_firewall_failures_need_diagnostics() {
    let runner = SystemCommandRunner;
    let error = runner
        .run(&CommandSpec {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "printf 'visible stdout'; printf 'visible stderr' >&2; exit 7".to_string(),
            ],
        })
        .expect_err("command should fail");
    let message = error.to_string();

    assert!(message.contains("status="));
    assert!(message.contains("exit status: 7") || message.contains("7"));
    assert!(message.contains("stdout="));
    assert!(message.contains("visible stdout"));
    assert!(message.contains("stderr="));
    assert!(message.contains("visible stderr"));
}

#[cfg(unix)]
#[test]
fn system_runner_bounds_output_because_firewall_errors_must_not_be_unbounded() {
    let runner = SystemCommandRunner;
    let error = runner
        .run(&CommandSpec {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "i=0; while [ \"$i\" -lt 5000 ]; do printf o; printf e >&2; i=$((i + 1)); done; exit 9".to_string(),
            ],
        })
        .expect_err("command should fail");
    let message = error.to_string();

    assert!(message.contains("truncated"));
    assert!(message.contains("stdout="));
    assert!(message.contains("stderr="));
    assert!(message.len() < 10_000);
}

#[test]
fn builds_ipset_argv_because_shell_interpolation_must_never_be_used() {
    let firewall = Firewall::new(
        "ssh_allow".to_string(),
        "ssh_ban".to_string(),
        10,
        86_400,
        FirewallBackend::Iptables,
        AddressFamily::Ipv4,
    )
    .expect("valid firewall config");
    let command = firewall.add_ip_command(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    assert_eq!(command.program, "ipset");
    assert_eq!(
        command.args,
        vec!["add", "ssh_allow", "1.2.3.4", "timeout", "10", "-exist"]
    );
}

#[test]
fn preflights_ipset_and_iptables_because_daemon_must_fail_closed_before_listening() {
    let firewall = Firewall::new(
        "ssh_allow".to_string(),
        "ssh_ban".to_string(),
        10,
        86_400,
        FirewallBackend::Iptables,
        AddressFamily::Ipv4,
    )
    .expect("valid firewall config");
    let runner = RecordingRunner::default();
    firewall
        .preflight(&runner)
        .expect("preflight should call runner");
    let commands = runner.commands.borrow();
    assert_eq!(commands.len(), 3);
    assert_eq!(commands[0].program, "ipset");
    assert_eq!(commands[1].program, "ipset");
    assert_eq!(commands[2].program, "iptables");
}

#[test]
fn setup_checks_before_inserting_because_recovery_must_not_duplicate_missing_rules() {
    let firewall = Firewall::new(
        "ssh_allow".to_string(),
        "ssh_ban".to_string(),
        10,
        86_400,
        FirewallBackend::Iptables,
        AddressFamily::Ipv4,
    )
    .expect("valid firewall config");
    let runner = RecordingRunner::default();

    firewall
        .setup(&runner, 22)
        .expect("setup should insert missing rules");

    let commands = runner.commands.borrow();
    assert_eq!(commands.len(), 10);
    assert_eq!(commands[0], firewall.create_ipset_command());
    assert_eq!(commands[1], firewall.create_ban_ipset_command());
    assert_eq!(commands[2], firewall.iptables_allow_check_command(22));
    assert_eq!(commands[3], firewall.iptables_allow_command(22));
    assert_eq!(commands[4], firewall.iptables_established_check_command(22));
    assert_eq!(commands[5], firewall.iptables_established_command(22));
    assert_eq!(commands[6], firewall.iptables_drop_check_command(22));
    assert_eq!(commands[7], firewall.iptables_drop_command(22));
    assert_eq!(commands[8], firewall.iptables_ban_drop_check_command());
    assert_eq!(commands[9], firewall.iptables_ban_drop_command());
}

/// The accept rule must exclude banned sources itself, because a re-run on an
/// older chain inserts it above the existing ban rule.
fn established_rule(program: &str, operation: &[&str], ssh_port: &str) -> CommandSpec {
    let rule = [
        "-p",
        "tcp",
        "--dport",
        ssh_port,
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED",
        "-m",
        "set",
        "!",
        "--match-set",
        "ssh_ban",
        "src",
        "-j",
        "ACCEPT",
    ];
    CommandSpec {
        program: program.to_string(),
        args: operation
            .iter()
            .chain(rule.iter())
            .map(ToString::to_string)
            .collect(),
    }
}

#[test]
fn setup_accepts_established_sessions_because_ip_timeout_must_not_cut_open_ssh_sessions() {
    for (backend, family, program) in [
        (FirewallBackend::Iptables, AddressFamily::Ipv4, "iptables"),
        (FirewallBackend::Ip6tables, AddressFamily::Ipv6, "ip6tables"),
    ] {
        let firewall = Firewall::new(
            "ssh_allow".to_string(),
            "ssh_ban".to_string(),
            10,
            86_400,
            backend,
            family,
        )
        .expect("valid firewall config");
        let runner = RecordingRunner::default();

        firewall
            .setup(&runner, 22)
            .expect("setup should insert missing rules");

        let commands = runner.commands.borrow();
        let position = |spec: &CommandSpec| commands.iter().position(|command| command == spec);
        let check = position(&established_rule(program, &["-C", "INPUT"], "22"));
        let insert = position(&established_rule(program, &["-I", "INPUT", "1"], "22"));
        let drop = position(&firewall.iptables_drop_command(22));
        assert!(check.is_some());
        assert!(check < insert);
        assert!(insert < drop, "a failed setup must not block open sessions");
    }
}

#[test]
fn setup_skips_existing_rules_because_recovery_must_converge_without_duplicates() {
    let firewall = Firewall::new(
        "ssh_allow".to_string(),
        "ssh_ban".to_string(),
        10,
        86_400,
        FirewallBackend::Iptables,
        AddressFamily::Ipv4,
    )
    .expect("valid firewall config");
    let runner = RecordingRunner::with_check_statuses(vec![
        command_status(true, 0, ""),
        command_status(true, 0, ""),
        command_status(true, 0, ""),
        command_status(true, 0, ""),
    ]);

    firewall
        .setup(&runner, 22)
        .expect("setup should skip existing rules");

    let commands = runner.commands.borrow();
    assert_eq!(commands.len(), 6);
    assert_eq!(commands[2], firewall.iptables_allow_check_command(22));
    assert_eq!(commands[3], firewall.iptables_established_check_command(22));
    assert_eq!(commands[4], firewall.iptables_drop_check_command(22));
    assert_eq!(commands[5], firewall.iptables_ban_drop_check_command());
}

#[test]
fn setup_fails_closed_on_unexpected_check_status_because_state_must_be_verified_before_mutation() {
    let firewall = Firewall::new(
        "ssh_allow".to_string(),
        "ssh_ban".to_string(),
        10,
        86_400,
        FirewallBackend::Iptables,
        AddressFamily::Ipv4,
    )
    .expect("valid firewall config");
    let runner = RecordingRunner::with_check_statuses(vec![command_status(
        false,
        2,
        "iptables check failed",
    )]);

    let error = firewall
        .setup(&runner, 22)
        .expect_err("unexpected check failure should fail setup");

    assert!(error.to_string().contains("iptables check failed"));
    let commands = runner.commands.borrow();
    assert_eq!(commands.len(), 3);
    assert_eq!(commands[2], firewall.iptables_allow_check_command(22));
}

#[test]
fn builds_ipv6_firewall_commands_because_ipv6_clients_need_matching_allow_rules() {
    let firewall = Firewall::new(
        "ssh6_allow".to_string(),
        "ssh6_ban".to_string(),
        10,
        86_400,
        FirewallBackend::Ip6tables,
        AddressFamily::Ipv6,
    )
    .expect("valid ipv6 firewall config");
    let create = firewall.create_ipset_command();
    assert_eq!(create.program, "ipset");
    assert!(create.args.contains(&"family".to_string()));
    assert!(create.args.contains(&"inet6".to_string()));
    let allow = firewall.iptables_allow_command(10022);
    assert_eq!(allow.program, "ip6tables");
    let check = firewall.iptables_allow_check_command(10022);
    assert_eq!(check.program, "ip6tables");
    assert_eq!(check.args[0], "-C");
    let add = firewall.add_ip_command(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(add.args[2], "::1");
}
