#!/usr/bin/env bash
# bounties-hunter tool provisioning script — idempotent, installs Section 7 tools
# from official upstreams into ~/.tools/ and builds the cybersec-kali Docker image.
# Run on the host shell: bash scripts/provision_tools.sh
set -u

export PATH="$HOME/.local/go/bin:$HOME/.local/bin:$HOME/.tools/bin:$PATH"
export GOPATH="${GOPATH:-$HOME/go}"
export GOBIN="$HOME/.tools/bin"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TOOLS="$HOME/.tools"
LOG="$TOOLS/provision.log"
INV="$TOOLS/inventory.md"

mkdir -p "$TOOLS/bin" "$TOOLS/venvs" "$TOOLS/src" "$TOOLS/wordlists" "$TOOLS/privesc" "$TOOLS/missions"

note() {
  echo "[$(date -Is)] $*" | tee -a "$LOG"
}

install_go_tool() {
  local bin_name="$1"
  local module_spec="$2"
  if [ -x "$TOOLS/bin/$bin_name" ]; then
    note "skip $bin_name (already present)"
    return 0
  fi
  if ! command -v go >/dev/null 2>&1; then
    note "WARN: go not found; skipping $bin_name ($module_spec)"
    return 1
  fi
  note "go install $module_spec"
  go install "$module_spec" >>"$LOG" 2>&1 && note "installed $bin_name" || note "FAILED $bin_name ($module_spec)"
}

install_venv_tool() {
  local name="$1"
  local pkg_spec="$2"
  local expected_bin="${3:-$name}"
  local py_spec="${4:-}"
  local venv_dir="$TOOLS/venvs/$name"
  if [ -x "$venv_dir/bin/$expected_bin" ]; then
    note "skip venv $name (binary $expected_bin already present)"
    return 0
  fi
  if [ -d "$venv_dir" ]; then
    note "repairing incomplete venv $name (missing bin/$expected_bin)"
    rm -rf "$venv_dir"
  fi
  note "creating venv for $name ($pkg_spec)"
  if command -v uv >/dev/null 2>&1; then
    local uv_py_args=()
    if [ -n "$py_spec" ]; then
      uv_py_args=(--python "$py_spec")
    fi
    uv venv "${uv_py_args[@]}" "$venv_dir" >>"$LOG" 2>&1 && uv pip install --python "$venv_dir/bin/python" "$pkg_spec" >>"$LOG" 2>&1 \
      && note "installed venv $name" || note "FAILED venv $name"
  else
    local py_bin="${py_spec:-python3}"
    command -v "$py_bin" >/dev/null 2>&1 || py_bin="python3"
    "$py_bin" -m venv "$venv_dir" >>"$LOG" 2>&1 && "$venv_dir/bin/pip" install --upgrade pip "$pkg_spec" >>"$LOG" 2>&1 \
      && note "installed venv $name" || note "FAILED venv $name"
  fi
}

clone_repo_tool() {
  local name="$1"
  local repo_url="$2"
  local dest="$TOOLS/src/$name"
  if [ -d "$dest/.git" ]; then
    note "skip git clone $name (already present)"
    return 0
  fi
  note "cloning $name from $repo_url"
  git clone --depth 1 "$repo_url" "$dest" >>"$LOG" 2>&1 && note "cloned $name" || note "FAILED clone $name"
}

step_go_tools() {
  install_go_tool subfinder  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  install_go_tool httpx      "github.com/projectdiscovery/httpx/cmd/httpx@latest"
  install_go_tool katana     "github.com/projectdiscovery/katana/cmd/katana@latest"
  install_go_tool nuclei     "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  install_go_tool ffuf       "github.com/ffuf/ffuf/v2@latest"
  install_go_tool dalfox     "github.com/hahwul/dalfox/v2@latest"
  if [ ! -x "$TOOLS/bin/gitleaks" ]; then
    install_go_tool gitleaks "github.com/zricethezav/gitleaks/v8@latest" || {
      note "falling back to official gitleaks release tarball"
      gl_url=$(curl -sfL https://api.github.com/repos/gitleaks/gitleaks/releases/latest \
        | grep -oE '"browser_download_url": *"[^"]*linux_x64\.tar\.gz"' | head -1 | cut -d'"' -f4)
      [ -n "$gl_url" ] && curl -sfL "$gl_url" | tar -xz -C "$TOOLS/bin" gitleaks && chmod +x "$TOOLS/bin/gitleaks" \
        && note "installed gitleaks from release tarball" || note "FAILED gitleaks tarball fallback"
    }
  fi
  if [ -x "$TOOLS/bin/nuclei" ]; then
    note "updating nuclei templates"
    "$TOOLS/bin/nuclei" -ut >>"$LOG" 2>&1 || note "WARN: nuclei template update failed"
  fi
}

step_python_tools() {
  install_venv_tool sqlmap       "sqlmap"
  install_venv_tool arjun        "arjun"
  install_venv_tool wafw00f      "wafw00f"
  install_venv_tool commix       "commix"
  install_venv_tool schemathesis "schemathesis"
  install_venv_tool mitmproxy    "mitmproxy"
  install_venv_tool semgrep      "semgrep"
  install_venv_tool impacket     "impacket" "smbclient.py"
  install_venv_tool sherlock     "sherlock-project" "sherlock"
  install_venv_tool theharvester "theHarvester @ git+https://github.com/laramies/theHarvester" "theHarvester"
  install_venv_tool netexec      "netexec @ git+https://github.com/Pennyw0rth/NetExec" "nxc"
  install_venv_tool strix        "strix-agent" "strix" "python3.12"
  install_venv_tool vulnhuntr    "vulnhuntr @ git+https://github.com/protectai/vulnhuntr" "vulnhuntr"
  # Upstream vulnhuntr imports requests in LLMs.py without always declaring it in metadata
  if [ -x "$TOOLS/venvs/vulnhuntr/bin/python" ]; then
    uv pip install --python "$TOOLS/venvs/vulnhuntr/bin/python" requests >>"$LOG" 2>&1 || true
  fi
}

step_git_and_binary_tools() {
  clone_repo_tool jwt_tool     "https://github.com/ticarpi/jwt_tool.git"
  if [ -d "$TOOLS/src/jwt_tool" ] && [ ! -x "$TOOLS/src/jwt_tool/.venv/bin/python" ]; then
    note "building jwt_tool virtualenv in $TOOLS/src/jwt_tool/.venv"
    uv venv --python 3.12 --clear "$TOOLS/src/jwt_tool/.venv" >>"$LOG" 2>&1 \
      && uv pip install --python "$TOOLS/src/jwt_tool/.venv/bin/python" -r "$TOOLS/src/jwt_tool/requirements.txt" >>"$LOG" 2>&1 \
      && note "built jwt_tool virtualenv" || note "WARN: jwt_tool virtualenv build failed"
  fi
  clone_repo_tool testssl      "https://github.com/drwetter/testssl.sh.git"
  clone_repo_tool routersploit "https://github.com/threat9/routersploit.git"
  clone_repo_tool stride-gpt   "https://github.com/mrwadams/stride-gpt.git"
  clone_repo_tool shannon      "https://github.com/KeygraphHQ/shannon.git"
  if [ -d "$TOOLS/src/shannon" ] && [ ! -f "$TOOLS/src/shannon/apps/cli/dist/index.mjs" ]; then
    if command -v node >/dev/null 2>&1; then
      note "building shannon CLI in $TOOLS/src/shannon"
      (
        cd "$TOOLS/src/shannon" && \
        if command -v pnpm >/dev/null 2>&1; then PNPM="pnpm"; else PNPM="npx --yes pnpm@10.33.0"; fi && \
        $PNPM install --frozen-lockfile && $PNPM build
      ) >>"$LOG" 2>&1 && note "built shannon CLI" || note "WARN: shannon CLI build failed"
    else
      note "WARN: node not found; skipping shannon CLI build"
    fi
  fi
  clone_repo_tool hexstrike-ai "https://github.com/0x4m4/hexstrike-ai.git"
  if [ -f "$TOOLS/src/hexstrike-ai/hexstrike_server.py" ] && ! "$TOOLS/src/hexstrike-ai/.venv/bin/python" "$TOOLS/src/hexstrike-ai/hexstrike_server.py" --help >/dev/null 2>&1; then
    if command -v uv >/dev/null 2>&1; then
      note "building Python 3.12 virtualenv for hexstrike-ai in $TOOLS/src/hexstrike-ai/.venv"
      (
        cd "$TOOLS/src/hexstrike-ai" && \
        uv venv --python 3.12 --clear .venv && \
        uv pip install --python .venv/bin/python \
          "flask>=2.3.0,<4.0.0" "requests>=2.31.0,<3.0.0" "psutil>=5.9.0,<6.0.0" \
          "fastmcp>=0.2.0,<1.0.0" "beautifulsoup4>=4.12.0,<5.0.0" "selenium>=4.15.0,<5.0.0" \
          "webdriver-manager>=4.0.0,<5.0.0" "aiohttp>=3.8.0,<4.0.0" "mitmproxy>=9.0.0,<11.0.0"
      ) >>"$LOG" 2>&1 && note "built hexstrike-ai venv" || note "WARN: hexstrike-ai venv build failed"
    else
      note "WARN: uv not found; skipping hexstrike-ai venv build"
    fi
  fi
  clone_repo_tool pskracker    "https://github.com/soxrok2212/PSKracker.git"

  # Trivy binary
  if [ ! -x "$TOOLS/bin/trivy" ]; then
    note "installing trivy binary into $TOOLS/bin"
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b "$TOOLS/bin" >>"$LOG" 2>&1 \
      && note "installed trivy" || note "FAILED trivy"
  fi

  # LinPEAS / WinPEAS scripts (authorized endpoint posture checks)
  if [ ! -s "$TOOLS/privesc/linpeas.sh" ]; then
    curl -sfL -o "$TOOLS/privesc/linpeas.sh" \
      https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh >>"$LOG" 2>&1 \
      && chmod +x "$TOOLS/privesc/linpeas.sh" && note "downloaded linpeas.sh" || note "WARN: linpeas.sh skipped"
  fi

  # Copy cgroup-capped kali-run wrapper into ~/.tools/bin/
  cp "$REPO_ROOT/docker/cybersec-kali/kali-run" "$TOOLS/bin/kali-run"
  chmod +x "$TOOLS/bin/kali-run"
}

step_kali_container() {
  if ! command -v docker >/dev/null 2>&1; then
    note "WARN: docker not available; skipping cybersec-kali build"
    return 0
  fi
  if docker image inspect cybersec-kali >/dev/null 2>&1; then
    note "skip cybersec-kali build (image present)"
    return 0
  fi
  note "building cybersec-kali Docker image"
  docker build -t cybersec-kali -f "$REPO_ROOT/docker/cybersec-kali/Dockerfile" "$REPO_ROOT/docker/cybersec-kali" >>"$LOG" 2>&1 \
    && note "cybersec-kali built" || note "FAILED cybersec-kali build"

  local strix_img="${STRIX_IMAGE:-ghcr.io/usestrix/strix-sandbox:1.4.2}"
  if docker image inspect "$strix_img" >/dev/null 2>&1; then
    note "skip strix sandbox image pull ($strix_img already present)"
  else
    note "pulling Strix sandbox Docker image ($strix_img)"
    docker pull "$strix_img" >>"$LOG" 2>&1 \
      && note "pulled $strix_img" || note "WARN: failed to pull $strix_img"
  fi
}

write_inventory() {
  cat > "$INV" <<EOF
# Tool Inventory (Generated $(date -Is))

| Tool | Location | Upstream |
|---|---|---|
| subfinder, httpx, katana, nuclei | \`~/.tools/bin/\` | github.com/projectdiscovery/* |
| ffuf | \`~/.tools/bin/ffuf\` | github.com/ffuf/ffuf |
| dalfox | \`~/.tools/bin/dalfox\` | github.com/hahwul/dalfox |
| gitleaks | \`~/.tools/bin/gitleaks\` | github.com/gitleaks/gitleaks |
| trivy | \`~/.tools/bin/trivy\` | github.com/aquasecurity/trivy |
| sqlmap, arjun, wafw00f, commix, schemathesis, mitmproxy, semgrep, impacket, sherlock, theHarvester, netexec | \`~/.tools/venvs/<tool>\` | Official PyPI / GitHub upstreams |
| strix, vulnhuntr | \`~/.tools/venvs/\` | usestrix/strix, protectai/vulnhuntr |
| jwt_tool, testssl.sh, routersploit, stride-gpt, shannon, hexstrike-ai, pskracker | \`~/.tools/src/\` | Official GitHub repos |
| nmap, arp-scan, avahi-browse, hcxdumptool, hcxtools, wifite, aircrack-ng, reaver, bully, hashcat, john, bettercap, smbmap, binwalk, lynis, psql, mysql, redis-cli, sqlite3, ldapsearch | \`cybersec-kali\` Docker (\`~/.tools/bin/kali-run\`) | kalilinux/kali-rolling |
EOF
  note "wrote inventory to $INV"
}

note "=== bounties-hunter provisioning start ==="
step_go_tools
step_python_tools
step_git_and_binary_tools
step_kali_container
write_inventory
note "=== bounties-hunter provisioning complete ==="
