"""Interactive ReconPipe shell: start it once (`reconpipe`), set a target, type simple commands.

    reconpipe> target example.com
    reconpipe (example.com)> scan
    reconpipe (example.com)> deps
    reconpipe (example.com)> cves
    reconpipe (example.com)> blast

Nothing typed here reaches a system shell: arguments are split with shlex and validated, targets go
through the same normalization as the CLI, and intrusive modes need per-target authorization.
"""

from __future__ import annotations

import cmd
import shlex
import webbrowser
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from reconpipe import __version__
from reconpipe.config import load_config
from reconpipe.phases import PHASE_NAMES
from reconpipe.runner import QUICK_PHASES, ScanOptions, authorize, build_config, execute, parse_phases
from reconpipe.state import StateStore, safe_name
from reconpipe.utils import normalize_domain, safe_text

BANNER = f"""[bold cyan]ReconPipe {__version__}[/] interactive shell. Type [bold]help[/] for commands, [bold]exit[/] to quit.
[red]Only scan targets you own or have written permission to test.[/]"""

# name -> (ScanOptions attribute or config path, parser, description)
SETTINGS: dict[str, tuple[str, Any, str]] = {
    "threads": ("threads", int, "concurrent network tasks"),
    "rate": ("rate_limit", float, "max requests/sec (0 = unlimited)"),
    "timeout": ("timeout", float, "per-request timeout in seconds"),
    "proxy": ("proxy", str, "HTTP proxy, e.g. http://127.0.0.1:8080"),
    "output": ("output", Path, "results directory"),
    "top-ports": ("top_ports", int, "number of top TCP ports to scan (1-100)"),
    "active": ("active", "bool", "include active attack payloads in 'scan' (asks for authorization)"),
    "default-creds": ("default_creds", "bool", "try default creds on Basic-auth panels (intrusive)"),
    "cve": ("no_cve", "notbool", "look up CVEs on OSV/NVD/CISA (off = fully offline)"),
    "bruteforce": ("no_bruteforce", "notbool", "DNS subdomain brute-force"),
    "allow-private": ("allow_private", "bool", "test private/loopback IPs of public targets"),
    "config": ("config", Path, "YAML config file"),
    "depth": ("blast.max_depth", int, "full blast recursion rounds"),
    "max-hosts": ("blast.max_new_hosts", int, "full blast cap on newly followed hosts"),
}
_KIND_HINT: dict[Any, str] = {int: "expected a whole number", float: "expected a number",
                              "bool": "expected on/off", "notbool": "expected on/off"}
TRUE, FALSE = {"on", "true", "yes", "1", "y"}, {"off", "false", "no", "0", "n"}


def _bool(v: str) -> bool:
    v = v.lower()
    if v in TRUE:
        return True
    if v in FALSE:
        return False
    raise ValueError(f"expected on/off, got {v!r}")


class ReconShell(cmd.Cmd):
    intro = ""
    doc_header = "Commands (type help <command>)"

    def __init__(self, console: Console | None = None, ask: Any = None, runner: Any = None):
        super().__init__()
        self.console = console or Console()
        self.ask = ask or self.console.input
        self.runner = runner or execute  # injectable for tests
        self.opts = ScanOptions()
        self.target: str | None = None    # as typed (may include :port)
        self.domain: str | None = None
        self.authorized: set[str] = set()  # targets confirmed this session for intrusive checks
        self.last_root: Path | None = None

    # ------------------------------------------------------------------------------------ plumbing
    @property
    def prompt(self) -> str:  # type: ignore[override]
        return f"reconpipe ({self.target})> " if self.target else "reconpipe> "

    def emptyline(self) -> bool:
        return False

    def default(self, line: str) -> bool:
        word = line.split()[0] if line.split() else line
        if word in ("quit", "q", "EOF"):
            return self.do_exit("")
        self.console.print(f"[red]Unknown command:[/] {safe_text(word, 60)}. Type [bold]help[/].")
        return False

    def onecmd(self, line: str) -> bool:
        try:
            return super().onecmd(line)
        except KeyboardInterrupt:
            self.console.print("\n[yellow]Interrupted. Completed phases are saved; use 'scan --resume'.[/]")
        except (ValueError, FileNotFoundError) as e:
            self.console.print(f"[red]Error:[/] {safe_text(e)}")
        return False

    def _args(self, arg: str) -> list[str]:
        try:
            return shlex.split(arg, posix=True)
        except ValueError as e:
            raise ValueError(f"could not parse arguments: {e}") from e

    def _use(self, t: str) -> None:
        normalize_domain(t)  # validates; raises ValueError
        self.target, self.domain = t.strip(), normalize_domain(t)
        self.last_root = None

    def _need_target(self, args: list[str]) -> list[str]:
        """Consume an optional leading target argument; require a current target."""
        if args and not args[0].startswith("-"):
            self._use(args.pop(0))
        if not self.target:
            raise ValueError("no target set: use 'target example.com' (or pass it: 'scan example.com')")
        return args

    def _root(self) -> Path:
        if self.last_root:
            return self.last_root
        if not self.domain:
            raise ValueError("no target set")
        return Path(self.opts.output) / safe_name(self.domain)

    def _store(self) -> StateStore:
        root = self._root()
        if not (root / "manifest.json").is_file():
            raise ValueError(f"no results for {self.domain} yet: run 'scan' or 'quick' first")
        return StateStore(root)

    def _scan(self, phases: list[str], args: list[str], *, blast: bool = False) -> None:
        resume = "--resume" in args
        opts = ScanOptions(**self.opts.__dict__)
        if blast:
            opts.active = "--passive" not in args
        elif "--active" in args:
            opts.active = True
        elif "--passive" in args:
            opts.active = False
        unknown = [a for a in args if a not in ("--resume", "--active", "--passive")]
        if unknown:
            raise ValueError(f"unknown option(s): {' '.join(unknown)}")
        assert self.target is not None
        domain, cfg = build_config(self.target, opts)
        if "active" in phases and not cfg.section("active").get("enabled"):
            self.console.print("[yellow]Active attack tests are OFF for this run[/] (the active phase will be "
                               "skipped). Use [bold]scan --active[/], [bold]set active on[/] or [bold]blast[/].")
        if domain in self.authorized:
            if cfg.section("active").get("enabled") or cfg.section("vulns").get("default_creds"):
                cfg.data["authorization"] = {"target": domain, "method": "shell-session"}
        elif not authorize(domain, cfg, self.console, ask=self.ask):
            return
        elif cfg.data.get("authorization"):
            self.authorized.add(domain)
        self.last_root = self.runner(domain, cfg, opts, phases, self.console, resume=resume, blast=blast)
        if self.last_root:
            from reconpipe.pipeline import print_findings_summary
            print_findings_summary(self.last_root, self.console)
            self.console.print(f"Results: [bold]{self.last_root}[/]  (try: findings, deps, cves, open)")

    # ------------------------------------------------------------------------------------ targets
    def do_target(self, arg: str) -> None:
        """target <host>      Set the current target (example.com, https://example.com, localhost:3000)."""
        args = self._args(arg)
        if not args:
            self.console.print(f"Current target: [bold]{safe_text(self.target or '(none)')}[/]")
            return
        self._use(args[0])
        self.console.print(f"Target set to [bold]{safe_text(self.target)}[/]")

    do_use = do_target

    # ------------------------------------------------------------------------------------ scans
    def do_scan(self, arg: str) -> None:
        """scan [target] [--active|--passive] [--resume]
        Full pipeline (all phases). Active payloads only with --active or 'set active on'."""
        args = self._need_target(self._args(arg))
        self._scan(list(PHASE_NAMES), args)

    def do_quick(self, arg: str) -> None:
        """quick [target] [--resume]   Fast passive run: subdomains, DNS, HTTP, tech, JS, dependencies, CVEs."""
        args = self._need_target(self._args(arg))
        if "--active" in args:
            raise ValueError("quick is passive; use 'scan --active' or 'blast' for active tests")
        self._scan(QUICK_PHASES, [a for a in args if a != "--passive"] + ["--passive"])

    def do_blast(self, arg: str) -> None:
        """blast [target] [--passive] [--resume]
        FULL BLAST: every phase incl. active tests (after authorization), deep crawling, then recursively
        follow new hosts/ports until a dead end. Limits: 'set depth N', 'set max-hosts N', 'set rate N'."""
        args = self._need_target(self._args(arg))
        self._scan(list(PHASE_NAMES), args, blast=True)

    def do_run(self, arg: str) -> None:
        """run <phases> [target] [--active] [--resume]   Run specific phases, e.g. 'run probe,fingerprint,deps,cve'."""
        args = self._args(arg)
        if not args:
            raise ValueError("usage: run <phase,phase,...> [target]")
        phases = parse_phases(args.pop(0))
        args = self._need_target(args)
        self._scan(phases, args)

    # ------------------------------------------------------------------------------------ results
    def do_findings(self, arg: str) -> None:
        """findings [severity]   Show findings for the current target (optionally only one severity)."""
        from reconpipe.report.generator import collect
        sev = (self._args(arg) or [None])[0]
        r = collect(self._store())
        t = Table(title=f"Findings - {safe_text(self.domain)}")
        for c in ("Severity", "Finding", "Where"):
            t.add_column(c, overflow="fold")
        rows = [f for f in r["findings"] if not sev or f["severity"] == sev.lower()]
        for f in rows[:200]:
            t.add_row(f["severity"].upper(), safe_text(f["title"], 200), safe_text(f.get("url") or f["host"], 200))
        self.console.print(t)
        self.console.print("  ".join(f"{s}: {n}" for s, n in r["severity_counts"].items()))

    def do_deps(self, arg: str) -> None:
        """deps   Show what the target relies on: server software, frameworks, JS libraries, packages."""
        from reconpipe.report.generator import collect
        deps = collect(self._store())["dependencies"]
        if not deps:
            self.console.print("[dim]No versioned dependencies found (run 'scan' or 'quick').[/]")
            return
        t = Table(title=f"Dependencies - {safe_text(self.domain)} ({len(deps)})")
        for c in ("Component", "Version", "Side", "Source", "CVEs", "Worst"):
            t.add_column(c, overflow="fold")
        for d in deps:
            t.add_row(safe_text(d["name"], 80), safe_text(d["version"], 40),
                      "client" if d.get("client_side") else "server",
                      safe_text(", ".join(d.get("sources", [])[:2]) or "-", 60), str(len(d.get("vulns", []))),
                      d.get("max_severity", "-") if d.get("vulns") else "-")
        self.console.print(t)

    def do_cves(self, arg: str) -> None:
        """cves [all]   Known vulnerabilities in the target's dependencies (KEV = exploited in the wild)."""
        from reconpipe.report.generator import collect
        deps = [d for d in collect(self._store())["dependencies"] if d.get("vulns")]
        if not deps:
            self.console.print("[green]No known CVEs matched[/] (or the cve phase has not run yet).")
            return
        limit = None if "all" in self._args(arg) else 8
        t = Table(title=f"CVEs - {safe_text(self.domain)}")
        for c in ("Component", "CVE", "Severity", "Score", "KEV", "Fixed in", "Summary"):
            t.add_column(c, overflow="fold")
        for d in deps:
            for v in d["vulns"][:limit]:
                t.add_row(safe_text(f"{d['name']} {d['version']}", 60), safe_text(v["id"], 30), v["severity"],
                          str(v.get("score") or "-"), "YES" if v.get("kev") else "",
                          safe_text(", ".join(v.get("fixed", [])[-2:]) or "-", 40), safe_text(v.get("summary"), 120))
        self.console.print(t)

    def do_report(self, arg: str) -> None:
        """report   Regenerate the HTML/JSON/Markdown reports for the current target."""
        from reconpipe.report.generator import generate
        for k, p in generate(self._store().root).items():
            self.console.print(f"[green]✓[/] {k}: {p}")

    def do_open(self, arg: str) -> None:
        """open   Open the HTML report in your browser."""
        p = (self._store().root / "report.html").resolve()
        if not p.is_file():
            raise ValueError("no report yet: run 'report'")
        webbrowser.open(p.as_uri())
        self.console.print(f"Opened {p}")

    # ------------------------------------------------------------------------------------ settings
    def do_set(self, arg: str) -> None:
        """set <option> <value>   e.g. 'set rate 10', 'set active on', 'set proxy http://127.0.0.1:8080'.
        'set exclude <regex>' adds a scope exclusion. 'options' lists everything."""
        args = self._args(arg)
        if len(args) < 2:
            raise ValueError("usage: set <option> <value>  (see 'options')")
        name, value = args[0].lower(), " ".join(args[1:])
        if name == "exclude":
            load_config(None, {"scope": {"exclude": [value]}})  # validates the regex
            self.opts.exclude.append(value)
            self.console.print(f"Excluding hosts matching {safe_text(value)}")
            return
        if name not in SETTINGS:
            raise ValueError(f"unknown option {name!r}; options: {', '.join(SETTINGS)}, exclude")
        attr, kind, _ = SETTINGS[name]
        try:
            parsed: Any = _bool(value) if kind == "bool" else (not _bool(value)) if kind == "notbool" else kind(value)
        except ValueError as e:
            raise ValueError(f"bad value for {name}: {value!r} ({_KIND_HINT.get(kind, e)})") from None
        trial = ScanOptions(**{**self.opts.__dict__, "extra": dict(self.opts.extra)})
        if "." in attr:
            sect, key = attr.split(".")
            trial.extra.setdefault(sect, {})[key] = parsed
        else:
            setattr(trial, attr, parsed)
        build_config(self.target or "example.com", trial)  # validate the full config before accepting
        self.opts = trial
        self.console.print(f"{name} = {safe_text(value)}")

    def do_unset(self, arg: str) -> None:
        """unset <option>   Reset an option to its default ('unset exclude' clears all exclusions)."""
        name = (self._args(arg) or [""])[0].lower()
        if name == "exclude":
            self.opts.exclude = []
        elif name in SETTINGS:
            attr = SETTINGS[name][0]
            if "." in attr:
                sect, key = attr.split(".")
                self.opts.extra.get(sect, {}).pop(key, None)
            else:
                setattr(self.opts, attr, getattr(ScanOptions(), attr))
        else:
            raise ValueError(f"unknown option {name!r}")
        self.console.print(f"{name} reset")

    def do_options(self, arg: str) -> None:
        """options   Show current settings."""
        t = Table(title="Options")
        for c in ("Option", "Value", "Meaning"):
            t.add_column(c)
        for name, (attr, kind, desc) in SETTINGS.items():
            if "." in attr:
                sect, key = attr.split(".")
                val: Any = self.opts.extra.get(sect, {}).get(key, "default")
            else:
                val = getattr(self.opts, attr)
                if kind == "notbool":
                    val = not val
                if isinstance(val, bool):
                    val = "on" if val else "off"
            t.add_row(name, safe_text(val if val is not None else "default"), desc)
        t.add_row("exclude", safe_text(", ".join(self.opts.exclude) or "-"), "host regexes excluded from scope")
        self.console.print(t)
        self.console.print(f"Target: {safe_text(self.target or '(none)')}   Authorized this session: "
                           f"{safe_text(', '.join(sorted(self.authorized)) or '-')}")

    do_show = do_options

    def do_phases(self, arg: str) -> None:
        """phases   List pipeline phases (usable with 'run')."""
        from reconpipe.phases import PHASES
        for i, P in enumerate(PHASES, 1):
            self.console.print(f"{i}. [bold]{P.name}[/] - {P.title}")
        self.console.print(f"{len(PHASES) + 1}. [bold]report[/] - Report Generation")

    def do_clear(self, arg: str) -> None:
        """clear   Clear the screen."""
        self.console.clear()

    def do_exit(self, arg: str) -> bool:
        """exit   Leave the shell (also: quit, Ctrl-D)."""
        self.console.print("Bye.")
        return True

    do_quit = do_exit
    do_EOF = do_exit

    def do_help(self, arg: str) -> None:
        """help [command]   Show help."""
        if arg:
            return super().do_help(arg)
        t = Table(show_header=False, box=None, padding=(0, 2))
        rows = [("target <host>", "set the target (example.com, localhost:3000)"),
                ("quick [host]", "fast passive recon + dependencies + CVEs"),
                ("scan [host] [--active]", "full pipeline (active payloads only when asked)"),
                ("blast [host] [--passive]", "FULL BLAST: everything, recursive until a dead end"),
                ("run <phases> [host]", "specific phases, e.g. run deps,cve"),
                ("findings [severity]", "show findings"), ("deps", "what the target relies on"),
                ("cves [all]", "known CVEs in its dependencies"), ("report / open", "rebuild / open the HTML report"),
                ("set <opt> <val>", "threads, rate, proxy, active, cve, depth ... ('options')"),
                ("phases", "list phases"), ("exit", "quit")]
        for a, b in rows:
            t.add_row(f"[bold]{escape(a)}[/]", escape(b))
        self.console.print(t)
        return None


def run_shell() -> None:
    console = Console()
    sh = ReconShell(console)
    console.print(BANNER)
    hist = Path.home() / ".reconpipe_history"
    try:
        import readline  # not available on stock Windows Python; the shell works without it

        try:
            readline.read_history_file(hist)
        except OSError:
            pass
    except ImportError:
        readline = None  # type: ignore[assignment]
    try:
        while True:
            try:
                sh.cmdloop()
                break
            except KeyboardInterrupt:
                console.print("\n[dim](Ctrl-C) type 'exit' to quit[/]")
    finally:
        if readline is not None:
            try:
                readline.set_history_length(1000)
                readline.write_history_file(hist)
                hist.chmod(0o600)
            except OSError:
                pass
