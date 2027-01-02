// Resolve stable versions numerically on the target machine. Never launch an
// installer left over from an earlier run if the download or digest check fails.
export function desktopInstallCommand(base: string, os: "macos" | "windows" | "linux"): string {
  const manifest = new URL("/releases/stable.json", base).href;
  if (os === "windows") {
    return [
      "& { $ErrorActionPreference='Stop'",
      "$cpu=if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }",
      "$arch=@{AMD64='x86_64';ARM64='aarch64'}[$cpu]",
      `$r=(Invoke-RestMethod '${manifest.replace(/'/g, "''")}').releases | Where-Object { $_.platform -eq 'windows' -and $_.architecture -eq $arch -and $_.status -eq 'published' -and $_.version -match '^[0-9]+[.][0-9]+[.][0-9]+$' -and $_.url -match '^https://.+[.]exe$' } | Sort-Object { [version]$_.version } -Descending | Select-Object -First 1`,
      "if (!$r -or !$arch) { throw 'No matching stable installer' }",
      "$file=Join-Path $env:TEMP ('aixnn-'+[guid]::NewGuid()+'.exe')",
      "Invoke-WebRequest -UseBasicParsing -Uri $r.url -OutFile $file",
      "if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $r.sha256) { throw 'SHA256 mismatch' }",
      "Start-Process -FilePath $file }",
    ].join("; ");
  }
  const mac = os === "macos";
  const file = mac ? "aixnn.dmg" : "aixnn.deb";
  const script = [
    "import json,platform,re,subprocess,sys",
    'a={"arm64":"aarch64"}.get(platform.machine(),platform.machine())',
    `r=max((x for x in json.load(sys.stdin)["releases"] if x["platform"]=="${os}" and x["architecture"]==a and x["status"]=="published" and re.fullmatch("[0-9]+[.][0-9]+[.][0-9]+",x["version"]) and x["url"].endswith(".${mac ? "dmg" : "deb"}")),key=lambda x:tuple(map(int,x["version"].split("."))))`,
    're.fullmatch("[0-9a-fA-F]{64}",r["sha256"]) or sys.exit("Invalid SHA256")',
    `subprocess.run(["curl","-fsSL","--proto","=https","-o","${file}","--",r["url"]],check=True)`,
    `subprocess.run([${mac ? '"shasum","-a","256"' : '"sha256sum"'},"-c","-"],input=(r["sha256"]+"  ${file}\\n").encode(),check=True)`,
  ].join(";");
  const install = mac ? "hdiutil attach aixnn.dmg" : "sudo apt install -y ./aixnn.deb && aixnn";
  return `curl -fsSL '${manifest.replace(/'/g, "'\\''")}' | python3 -c '${script}' && ${install}`;
}
