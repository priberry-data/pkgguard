// `pkgguard setup` prints aliases. It never writes them anywhere: you add them to your shell file yourself.
const TOOLS = ["npm", "pnpm", "yarn", "pip", "pip3", "uv"];

export function setupText(shell) {
  const s = (shell || "").toLowerCase();
  const blocks = {
    "bash / zsh (add to ~/.bashrc or ~/.zshrc)": TOOLS.map((t) => `alias ${t}='pkgguard wrap ${t} --'`).join("\n"),
    "fish (add to ~/.config/fish/config.fish)": TOOLS.map((t) => `function ${t}; pkgguard wrap ${t} -- $argv; end`).join("\n"),
    "PowerShell (add to $PROFILE)": TOOLS.map((t) => `function ${t} { pkgguard wrap ${t} '--' @args }`).join("\n"),
  };
  const pick = s === "fish" ? [1] : s === "powershell" || s === "pwsh" ? [2] : s === "bash" || s === "zsh" ? [0] : [0, 1, 2];
  if (s && !["fish", "powershell", "pwsh", "bash", "zsh"].includes(s)) throw new Error("--shell must be bash, zsh, fish or powershell");
  const keys = Object.keys(blocks);
  const out = ["Package Guard does not change your shell files, npmrc or pip.conf. To check installs you type, add these lines yourself:", ""];
  for (const i of pick) out.push(`# ${keys[i]}`, blocks[keys[i]], "");
  out.push("Aliases only cover commands typed in that shell. Coding agents run their own shells: for Claude Code, see", "https://github.com/priberry-data/pkgguard/blob/main/docs/claude-code-hook.md", "To skip Package Guard for one command: `command npm ...` (bash, zsh, fish) or `npm.cmd ...` (PowerShell).", ...(pick.includes(2) ? ["In PowerShell, write '--' with the quotes when a command needs it (npm run build '--' --watch): PowerShell drops a bare --."] : []), "");
  return out.join("\n");
}
