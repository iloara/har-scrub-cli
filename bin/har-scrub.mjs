#!/usr/bin/env node
/**
 * har-scrub CLI — Local zero-dependency HAR 1.2 sanitizer & 4xx/5xx cURL exporter.
 * MIT License · Copyright (c) 2026 iloara (https://repromint.iloara.com)
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import {
  exportFailingCurlMarkdown,
  formatSummaryReport,
  runSelfTest,
  scrubHar,
} from '../src/scrubber.mjs';

const VERSION = '1.0.0';

const HELP_TEXT = `har-scrub v${VERSION} — Local zero-dependency HAR 1.2 secret scrubber & failing cURL exporter

USAGE
  har-scrub <input.har | -> [options]
  har-scrub --selftest

OPTIONS
  -o, --output <file>    Write sanitized HAR JSON to <file> (use "-" for stdout)
      --summary          Print redaction counts by category
      --curl             Export failing 4xx/5xx requests as sanitized reproduction cURL Markdown
      --curl-out <file>  Write sanitized 4xx/5xx cURL Markdown directly to <file>
      --redact <string>  Additional literal secret/domain to redact (repeatable)
      --dry-run          Scan and print summary without writing an output .har file
      --selftest         Run deterministic offline self-test suite and exit
  -h, --help             Show this help message
  -v, --version          Print version

EXAMPLES
  har-scrub session.har -o clean.har --summary
  har-scrub session.har --curl > failing-requests.md
  har-scrub session.har -o clean.har --curl-out bug-repro.md --summary
  cat session.har | har-scrub - -o clean.har

WEB WORKBENCH
  Visual network waterfall, DOM snapshot & 1-click issue ZIP (100% local in browser):
  https://repromint.iloara.com
`;

function parseArgs(argv) {
  const opts = {
    input: null,
    output: null,
    summary: false,
    curl: false,
    curlOut: null,
    dryRun: false,
    selftest: false,
    help: false,
    version: false,
    customSecrets: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--selftest') {
      opts.selftest = true;
    } else if (arg === '--summary') {
      opts.summary = true;
    } else if (arg === '--curl') {
      opts.curl = true;
    } else if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '-o' || arg === '--output') {
      const next = argv[++i];
      if (!next) throw new Error(`Missing file path after ${arg}`);
      opts.output = next;
    } else if (arg.startsWith('--output=')) {
      opts.output = arg.slice('--output='.length);
    } else if (arg === '--curl-out') {
      const next = argv[++i];
      if (!next) throw new Error('Missing file path after --curl-out');
      opts.curlOut = next;
      opts.curl = true;
    } else if (arg.startsWith('--curl-out=')) {
      opts.curlOut = arg.slice('--curl-out='.length);
      opts.curl = true;
    } else if (arg === '--redact') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value after --redact');
      opts.customSecrets.push(next);
    } else if (arg.startsWith('--redact=')) {
      opts.customSecrets.push(arg.slice('--redact='.length));
    } else if (arg !== '-' && arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}. Run "har-scrub --help" for usage.`);
    } else if (!opts.input) {
      opts.input = arg;
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }

  return opts;
}

function defaultCleanPath(inputPath) {
  const parsed = path.parse(inputPath);
  if (parsed.ext.toLowerCase() === '.har') {
    return path.join(parsed.dir, `${parsed.name}.clean.har`);
  }
  return `${inputPath}.clean.har`;
}

export async function runCli(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }

  if (opts.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  if (opts.selftest) {
    try {
      const res = runSelfTest();
      process.stdout.write(
        `PASS: har-scrub deterministic self-test succeeded (${res.summary.totalRedactions} synthetic secrets scrubbed, zero leaks).\n`
      );
      process.stdout.write(`${formatSummaryReport(res.summary, 'selftest fixture')}\n`);
      return 0;
    } catch (err) {
      process.stderr.write(`${err.message}\n`);
      return 1;
    }
  }

  if (!opts.input) {
    if (!process.stdin.isTTY) {
      opts.input = '-';
    } else {
      process.stderr.write('Error: Missing <input.har> path. Run "har-scrub --help" for usage.\n');
      return 2;
    }
  }

  let rawText;
  const sourceLabel = opts.input === '-' ? 'stdin' : opts.input;
  try {
    rawText =
      opts.input === '-'
        ? fs.readFileSync(0, 'utf8')
        : fs.readFileSync(opts.input, 'utf8');
  } catch (err) {
    process.stderr.write(`Error reading "${sourceLabel}": ${err.message}\n`);
    return 1;
  }

  let result;
  try {
    result = scrubHar(rawText, { customSecrets: opts.customSecrets });
  } catch (err) {
    process.stderr.write(`Error parsing HAR "${sourceLabel}": ${err.message}\n`);
    return 1;
  }

  const { sanitizedHar, summary } = result;
  let stdoutOccupied = false;

  // Write sanitized HAR output unless user only requested `--curl` (without `-o`) or `--dry-run`
  let targetHarOut = opts.output;
  if (!targetHarOut && !opts.dryRun && !opts.curl) {
    targetHarOut = opts.input === '-' ? '-' : defaultCleanPath(opts.input);
  }

  if (targetHarOut && !opts.dryRun) {
    const jsonPayload = `${JSON.stringify(sanitizedHar, null, 2)}\n`;
    if (targetHarOut === '-') {
      process.stdout.write(jsonPayload);
      stdoutOccupied = true;
    } else {
      fs.mkdirSync(path.dirname(path.resolve(targetHarOut)), { recursive: true });
      fs.writeFileSync(targetHarOut, jsonPayload, 'utf8');
      if (!opts.summary && !opts.curl) {
        process.stderr.write(
          `Wrote sanitized HAR to ${targetHarOut} (${summary.totalRedactions} secrets redacted across ${summary.totalEntries} entries).\n`
        );
      }
    }
  }

  if (opts.curl) {
    const curlMd = exportFailingCurlMarkdown(sanitizedHar, summary);
    if (opts.curlOut) {
      fs.mkdirSync(path.dirname(path.resolve(opts.curlOut)), { recursive: true });
      fs.writeFileSync(opts.curlOut, curlMd, 'utf8');
    } else if (!stdoutOccupied) {
      process.stdout.write(curlMd);
      stdoutOccupied = true;
    } else {
      process.stderr.write(`\n${curlMd}`);
    }
  }

  if (opts.summary || opts.dryRun) {
    const report = `${formatSummaryReport(summary, sourceLabel)}\n`;
    if (stdoutOccupied) {
      process.stderr.write(report);
    } else {
      process.stdout.write(report);
    }
  }

  return 0;
}

const invokedDirectly =
  process.argv[1] &&
  fs.existsSync(process.argv[1]) &&
  fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url));

if (invokedDirectly) {
  runCli().then((code) => {
    process.exitCode = code;
  });
}
