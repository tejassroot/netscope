package cli

import (
	"fmt"
	"io"
	"strings"
)

func cmdCompletion(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: netscope completion <bash|zsh|fish>")
		return 2
	}
	shell := strings.ToLower(strings.TrimSpace(args[0]))
	switch shell {
	case "bash":
		_, _ = io.WriteString(stdout, bashCompletion)
		return 0
	case "zsh":
		_, _ = io.WriteString(stdout, zshCompletion)
		return 0
	case "fish":
		_, _ = io.WriteString(stdout, fishCompletion)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unsupported shell %q (supported: bash, zsh, fish)\n", args[0])
		return 2
	}
}

const bashCompletion = `# bash completion for netscope
_netscope_completions() {
    local cur prev cmds
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    cmds="scan discover import diff history completion doctor version help"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
        return 0
    fi

    case "${COMP_WORDS[1]}" in
        scan|discover)
            local flags="--mode --profile --ports -p --top-ports --exclude --exclude-file --targets-file -iL --concurrency -c --rate --timeout --scan-timeout --timing --interface -e --max-hosts --udp --os --scripts --no-tls --no-http --no-dns --Pn --open --no-history --diff --diff-against --format -f --out -o --out-dir --history-dir --config --no-color --quiet -q --verbose -v --help"
            case "${prev}" in
                --mode) COMPREPLY=( $(compgen -W "hybrid nmap fast" -- "${cur}") ); return 0 ;;
                --profile) COMPREPLY=( $(compgen -W "discovery quick standard deep full" -- "${cur}") ); return 0 ;;
                --format|-f) COMPREPLY=( $(compgen -W "terminal json csv md html" -- "${cur}") ); return 0 ;;
                --timing) COMPREPLY=( $(compgen -W "T0 T1 T2 T3 T4 T5" -- "${cur}") ); return 0 ;;
            esac
            if [[ ${cur} == -* ]]; then
                COMPREPLY=( $(compgen -W "${flags}" -- "${cur}") )
            fi
            ;;
        import)
            local flags="--probe --concurrency --timeout --no-history --diff --diff-against --format -f --out -o --out-dir --history-dir --no-color --help"
            if [[ ${cur} == -* ]]; then
                COMPREPLY=( $(compgen -W "${flags}" -- "${cur}") )
            fi
            ;;
        diff)
            local flags="--format -f --out -o --history-dir --no-color --help"
            if [[ ${cur} == -* ]]; then
                COMPREPLY=( $(compgen -W "${flags}" -- "${cur}") )
            fi
            ;;
        history)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "list show delete path" -- "${cur}") )
            fi
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
            ;;
    esac
}
complete -F _netscope_completions netscope
`

const zshCompletion = `#compdef netscope

_netscope() {
  local -a commands
  commands=(
    'scan:Scan CIDR ranges, IPs, or hostnames'
    'discover:LAN/subnet host discovery'
    'import:Import an existing Nmap XML file'
    'diff:Compare two scan snapshots or files'
    'history:Manage saved scan snapshots'
    'completion:Generate shell completion scripts'
    'doctor:Verify Nmap binary, databases, and environment'
    'version:Show build and Nmap version information'
    'help:Show help text'
  )

  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi

  case "$words[2]" in
    completion)
      _values 'shell' bash zsh fish
      ;;
    history)
      _values 'action' list show delete path
      ;;
    scan|discover)
      _arguments \
        '--mode[Scan engine]:mode:(hybrid nmap fast)' \
        '--profile[Scan profile]:profile:(discovery quick standard deep full)' \
        '(-p --ports)'{-p,--ports}'[Port specification]:ports:' \
        '--top-ports[Top N TCP ports]:count:' \
        '--exclude[Exclude targets]:targets:' \
        '--exclude-file[Exclude file]:file:_files' \
        '(-iL --targets-file)'{-iL,--targets-file}'[Target file]:file:_files' \
        '(-c --concurrency)'{-c,--concurrency}'[Worker concurrency]:num:' \
        '--rate[Rate limit per second]:rate:' \
        '--timeout[Probe timeout]:duration:' \
        '--scan-timeout[Overall scan timeout]:duration:' \
        '--timing[Nmap timing template]:timing:(T0 T1 T2 T3 T4 T5)' \
        '(-e --interface)'{-e,--interface}'[Network interface]:iface:' \
        '--max-hosts[Max expanded CIDR hosts]:count:' \
        '--udp[Enable UDP top-ports scan]' \
        '--os[Enable OS fingerprinting]' \
        '--scripts[NSE scripts]:scripts:' \
        '--no-tls[Skip TLS probes]' \
        '--no-http[Skip HTTP probes]' \
        '--no-dns[Skip reverse DNS]' \
        '--Pn[Skip ping in Nmap]' \
        '--open[Only report open ports]' \
        '--no-history[Skip saving snapshot]' \
        '--diff[Diff against previous scan]' \
        '--diff-against[Diff against ID or file]:ref:' \
        '(-f --format)'{-f,--format}'[Output formats]:format:(terminal json csv md html)' \
        '(-o --out)'{-o,--out}'[Output file]:file:_files' \
        '--out-dir[Output directory]:dir:_directories' \
        '--history-dir[History directory]:dir:_directories' \
        '--config[Config JSON file]:file:_files' \
        '--no-color[Disable ANSI colors]' \
        '(-q --quiet)'{-q,--quiet}'[Suppress status messages]' \
        '(-v --verbose)'{-v,--verbose}'[Verbose progress]'
      ;;
  esac
}

_netscope "$@"
`

const fishCompletion = `# fish completion for netscope
complete -c netscope -f
complete -c netscope -n '__fish_use_subcommand' -a 'scan discover import diff history completion doctor version help'
complete -c netscope -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'
complete -c netscope -n '__fish_seen_subcommand_from history' -a 'list show delete path'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l mode -a 'hybrid nmap fast'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l profile -a 'discovery quick standard deep full'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -s p -l ports -d 'Port specification'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l top-ports -d 'Top N TCP ports'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l exclude -d 'Exclude targets'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l exclude-file -d 'Exclude file'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l targets-file -d 'Target file'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -s c -l concurrency -d 'Worker concurrency'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l timing -a 'T0 T1 T2 T3 T4 T5'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -s e -l interface -d 'Network interface'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -s f -l format -a 'terminal json csv md html'
complete -c netscope -n '__fish_seen_subcommand_from scan discover' -l diff -d 'Diff against previous scan'
`
