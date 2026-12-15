mod app;

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(app::run_cli(
        std::env::args_os(),
        integrity_guard::storage::History::open,
    ))
}
