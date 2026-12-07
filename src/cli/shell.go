package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CommandHelp detects help syntax attached to a value-taking command flag.
func CommandHelp(args []string, commands ...string) (string, bool) {
	for index := 0; index+1 < len(args); index++ {
		next := args[index+1]
		if next != "--help" && next != "-h" && next != "help" {
			continue
		}
		for _, command := range commands {
			if args[index] == "--"+command {
				return command, true
			}
		}
	}
	return "", false
}

// RunShellCommand prints server shell integration output and returns its exit code.
func RunShellCommand(arguments []string, stdout, stderr io.Writer, binary string) int {
	return runShellCommand(arguments, stdout, stderr, binary, false)
}

// RunClientShellCommand prints client shell integration output and returns its exit code.
func RunClientShellCommand(arguments []string, stdout, stderr io.Writer, binary string) int {
	return runShellCommand(arguments, stdout, stderr, binary, true)
}

func runShellCommand(arguments []string, stdout, stderr io.Writer, binary string, client bool) int {
	if len(arguments) == 0 {
		_, _ = fmt.Fprintf(stderr, "%s: Usage: --shell [completions|init] [SHELL]\n", binary)
		return 2
	}
	if len(arguments) > 2 {
		_, _ = fmt.Fprintf(stderr, "%s: --shell accepts an action and optional shell name\n", binary)
		return 2
	}
	action := arguments[0]
	shell := ""
	if len(arguments) == 2 {
		shell = arguments[1]
	}
	if shell == "" {
		shell = detectedShell()
	}
	switch action {
	case "completions":
		return writeCompletions(stdout, stderr, shell, filepath.Base(binary), client)
	case "init":
		return writeShellInit(stdout, stderr, shell, filepath.Base(binary))
	default:
		_, _ = fmt.Fprintf(stderr, "%s: unknown --shell action %q; run --shell --help\n", binary, action)
		return 2
	}
}

// WriteShellHelp writes usage for shell integration commands.
func WriteShellHelp(out io.Writer, binary string) int {
	_, err := fmt.Fprintf(out, `Shell integration for %s

Usage:
  %s --shell completions [bash|zsh|fish|powershell|pwsh]
  %s --shell init [bash|zsh|fish|sh|dash|ksh|powershell|pwsh]

When omitted, the shell is detected from SHELL (bash is the fallback).
The init action prints a command suitable for evaluation in the shell.
`, binary, binary, binary)
	if err != nil {
		return 1
	}
	return 0
}

func detectedShell() string {
	if shell := filepath.Base(strings.TrimSpace(os.Getenv("SHELL"))); shell != "." && shell != "/" && shell != "" {
		return strings.ToLower(shell)
	}
	return "bash"
}

func writeCompletions(stdout, stderr io.Writer, shell, binary string, client bool) int {
	command := quoteForShell(shell, binary)
	words := "--help --version --shell --server --token --token-file --user --config --debug --color --output --limit --type --os --architecture health login logout list search get push pull copy tag rm"
	if !client {
		words = "--help --version --status --shell --service --maintenance --update --config --data --cache --log --backup --pid --address --port --baseurl --mode --daemon --debug --i2p --color --lang"
	}
	var script string
	switch shell {
	case "bash":
		script = fmt.Sprintf("_casreg_complete() { local cur=\"${COMP_WORDS[COMP_CWORD]}\"; if [[ ${COMP_CWORD} -gt 1 && ${COMP_WORDS[COMP_CWORD-1]} == --color ]]; then COMPREPLY=( $(compgen -W 'auto on off' -- \"$cur\") ); return; fi; COMPREPLY=( $(compgen -W '%s' -- \"$cur\") ); }\ncomplete -F _casreg_complete %s\n", words, command)
	case "zsh":
		script = fmt.Sprintf("#compdef %s\n_casreg_complete() { _arguments '*: :((%s))' '--color[Color output]:color:(auto on off)' }\n_casreg_complete\n", command, words)
	case "fish":
		script = fmt.Sprintf("complete -c %s -f -a '%s'\ncomplete -c %s -l color -xa 'auto on off'\n", command, words, command)
	case "powershell", "pwsh":
		items := strings.ReplaceAll(words, " ", "','")
		script = fmt.Sprintf("Register-ArgumentCompleter -Native -CommandName %s -ScriptBlock { param($wordToComplete, $commandAst) if ($commandAst.CommandElements.Count -gt 1 -and $commandAst.CommandElements[-2].ToString() -eq '--color') { 'auto','on','off' | Where-Object { $_ -like \"$wordToComplete*\" }; return }; '%s' | Where-Object { $_ -like \"$wordToComplete*\" } }\n", command, items)
	case "sh", "dash", "ksh":
		_, _ = fmt.Fprintf(stderr, "%s: shell %q does not support programmable completions\n", binary, shell)
		return 2
	default:
		_, _ = fmt.Fprintf(stderr, "%s: unsupported shell %q\n", binary, shell)
		return 1
	}
	if _, err := io.WriteString(stdout, script); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: write shell completions: %v\n", binary, err)
		return 1
	}
	return 0
}

func writeShellInit(stdout, stderr io.Writer, shell, binary string) int {
	command := quoteForShell(shell, binary)
	var line string
	switch shell {
	case "bash", "zsh":
		line = fmt.Sprintf("source <(%s --shell completions %s)\n", command, shell)
	case "fish":
		line = fmt.Sprintf("%s --shell completions fish | source\n", command)
	case "sh", "dash", "ksh":
		line = fmt.Sprintf("# %s: %s has no programmable completion, nothing to load\n", binary, shell)
	case "powershell", "pwsh":
		line = fmt.Sprintf("Invoke-Expression (& %s --shell completions powershell)\n", command)
	default:
		_, _ = fmt.Fprintf(stderr, "%s: unsupported shell %q\n", binary, shell)
		return 1
	}
	if _, err := io.WriteString(stdout, line); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: write shell init command: %v\n", binary, err)
		return 1
	}
	return 0
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func quoteForShell(shell, value string) string {
	if shell == "powershell" || shell == "pwsh" {
		return "'" + strings.ReplaceAll(value, "'", "''") + "'"
	}
	return shellQuote(value)
}
