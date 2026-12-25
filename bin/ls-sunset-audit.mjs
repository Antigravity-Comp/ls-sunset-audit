#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { scanProject } from '../src/scanner.mjs';
import { formatTerminalReport, formatMarkdownReport } from '../src/reporter.mjs';

const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

function printHelp() {
  console.log(`
ls-sunset-audit v${pkg.version}
100% offline Lemon Squeezy March 31, 2027 shutdown codebase scanner.

Usage:
  npx ls-sunset-audit [project-dir] [options]

Options:
  -m, --markdown [file]   Write full Markdown audit report (default: LS_MIGRATION_REPORT.md)
  -j, --json              Output machine-readable JSON report to stdout
      --no-color          Disable ANSI terminal colors
  -v, --version           Print CLI version
  -h, --help              Show this help message
`);
}

export function runCli(argv = process.argv.slice(2), io = { log: console.log, error: console.error }) {
  let targetDir = '.';
  let markdownPath = null;
  let jsonOutput = false;
  let useColor = process.stdout.isTTY !== false && !process.env.NO_COLOR;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      printHelp();
      return 0;
    }
    if (arg === '-v' || arg === '--version') {
      io.log(pkg.version);
      return 0;
    }
    if (arg === '-j' || arg === '--json') {
      jsonOutput = true;
      continue;
    }
    if (arg === '--no-color') {
      useColor = false;
      continue;
    }
    if (arg === '-m' || arg === '--markdown' || arg === '-o' || arg === '--output') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        markdownPath = next;
        i++;
      } else {
        markdownPath = 'LS_MIGRATION_REPORT.md';
      }
      continue;
    }
    if (!arg.startsWith('-')) {
      targetDir = arg;
    }
  }

  let report;
  try {
    report = scanProject(targetDir);
  } catch (err) {
    io.error(`Error: ${err.message}`);
    return 1;
  }

  if (markdownPath) {
    const resolvedMd = path.resolve(markdownPath);
    fs.writeFileSync(resolvedMd, formatMarkdownReport(report), 'utf8');
  }

  if (jsonOutput) {
    io.log(JSON.stringify(report, null, 2));
  } else {
    io.log(formatTerminalReport(report, { color: useColor }));
    if (markdownPath) {
      io.log(`Saved full Markdown audit report to: ${path.resolve(markdownPath)}\n`);
    }
  }

  return 0;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('ls-sunset-audit') || process.argv[1]?.endsWith('ls-sunset-audit.mjs')) {
  const code = runCli();
  process.exitCode = code;
}
