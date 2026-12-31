//! `ugos-cli guard`: operations decided by `ugos-guard` instead of this process.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

/// Arguments of `ugos-cli guard`.
///
/// None of the global sign-in options apply here: the guard holds the NAS
/// session, and this process only sends it a request.
#[derive(Debug, Args)]
pub struct GuardArgs {
    /// The command that reaches the guard, such as `ssh guard-host`.
    ///
    /// Split on whitespace and started without a shell; the request goes to
    /// its stdin, never onto its command line.
    #[arg(long = "guard-command", env = "UGOS_GUARD_COMMAND")]
    pub guard_command: Option<String>,

    /// Seconds to wait for the guard's answer.
    #[arg(
        long = "guard-timeout",
        env = "UGOS_GUARD_TIMEOUT",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub guard_timeout: u64,

    /// A short-lived owner grant, for an action the policy reserves for one.
    /// Passed on unchanged; only the guard can tell whether it is valid.
    #[arg(long)]
    pub grant: Option<String>,

    /// What to ask for.
    #[command(subcommand)]
    pub action: GuardAction,
}

/// The guarded operations. Each maps to exactly one guard action.
#[derive(Debug, Subcommand)]
pub enum GuardAction {
    /// Disposable virtual machines the guard manages.
    Vm {
        #[command(subcommand)]
        action: GuardVmAction,
    },
    /// Compose projects the guard manages.
    Compose {
        #[command(subcommand)]
        action: GuardComposeAction,
    },
    /// Your own managed resources of one kind.
    Inventory {
        /// Which kind to list.
        kind: GuardKind,
    },
    /// The read-only compatibility and access report.
    Diagnostics,
    /// A capacity and telemetry snapshot.
    Telemetry,
    /// Send a request written out in full, as the guard schema describes it.
    ///
    /// The file is checked against the schema before it is sent; unknown
    /// fields are refused. Its `request_id` is used as written.
    Request {
        /// The request file, or `-` for stdin.
        #[arg(long)]
        json: PathBuf,
    },
}

/// Kinds that `ugos-cli guard inventory` lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GuardKind {
    /// Virtual machines.
    Vm,
    /// Compose projects.
    Compose,
}

/// `ugos-cli guard vm`.
#[derive(Debug, Subcommand)]
pub enum GuardVmAction {
    /// Clone an approved template into a new VM.
    Create {
        /// The new VM's id.
        id: String,
        /// The approved template.
        #[arg(long)]
        template: String,
    },
    /// Power on.
    Start {
        /// The VM's id.
        id: String,
    },
    /// Shut down.
    Stop {
        /// The VM's id.
        id: String,
        /// Pull the plug instead of asking the guest to shut down.
        #[arg(long)]
        force: bool,
    },
    /// Take a snapshot.
    Snapshot {
        /// The VM's id.
        id: String,
    },
    /// Return to a snapshot, losing what changed since.
    Revert {
        /// The VM's id.
        id: String,
        /// The snapshot to return to.
        #[arg(long)]
        snapshot: String,
    },
    /// Shut down and delete the VM and its disks.
    Retire {
        /// The VM's id.
        id: String,
    },
}

/// `ugos-cli guard compose`.
#[derive(Debug, Subcommand)]
pub enum GuardComposeAction {
    /// Instantiate an approved project template.
    Create {
        /// The new project's id.
        id: String,
        /// The approved template.
        #[arg(long)]
        template: String,
        /// A host port for a named template port, as `name=port`; repeat for
        /// each published port. Must lie in your allowed range.
        #[arg(long = "publish", value_name = "NAME=PORT")]
        ports: Vec<String>,
    },
    /// Move the running project to another approved template revision. Its
    /// volumes and host ports stay.
    Update {
        /// The project's id.
        id: String,
        /// The approved template revision.
        #[arg(long)]
        template: String,
    },
    /// Start the project.
    Start {
        /// The project's id.
        id: String,
    },
    /// Stop the project.
    Stop {
        /// The project's id.
        id: String,
    },
    /// Always refused: stop the project, then start it.
    Restart {
        /// The project's id.
        id: String,
    },
    /// The project's state.
    Status {
        /// The project's id.
        id: String,
    },
    /// The end of the captured part of one service's log. It can hold secrets.
    ///
    /// Newer lines may exist unless the answer says `complete: true`.
    Logs {
        /// The project's id.
        id: String,
        /// The service of the project's template.
        #[arg(long)]
        service: String,
        /// How many lines from the end of what was captured, 1 to 1000
        /// [default: 200].
        #[arg(long)]
        lines: Option<u32>,
    },
    /// Remove the project and its containers. Report volumes for operator cleanup.
    Remove {
        /// The project's id.
        id: String,
    },
}
