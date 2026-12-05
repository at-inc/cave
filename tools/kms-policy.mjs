#!/usr/bin/env node
// kms-policy.mjs --template t.json --account A --parent-role ARN --deploy-role ARN --deployer ARN --pcr0 HEX
// Renders the E1 key policy for one CAVE release (E1: the Aside Vault spec's release chain, §12). The enclave compiles in a
// byte-identical copy of the template and compares GetKeyPolicy with its own rendering before first use.
import { readFileSync } from 'node:fs';

const args = process.argv.slice(2);
const die = (msg) => {
  console.error(`kms-policy: ${msg}`);
  process.exit(2);
};
const opt = (name) => {
  const i = args.indexOf(`--${name}`);
  if (i < 0 || i + 1 >= args.length) die(`--${name} is required`);
  return args[i + 1];
};
const pcr0 = opt('pcr0');
if (!/^[0-9a-f]{96}$/.test(pcr0)) die('pcr0 must be 96 lowercase hex characters');
const vars = {
  ACCOUNT_ID: opt('account'),
  PARENT_ROLE_ARN: opt('parent-role'),
  DEPLOY_ROLE_ARN: opt('deploy-role'),
  DEPLOYER_ARN: opt('deployer'),
  PCR0: pcr0,
};
const out = readFileSync(opt('template'), 'utf8').replace(/\$\{([A-Z0-9_]+)\}/g, (_, k) => vars[k] ?? die(`no value for ${k}`));
process.stdout.write(JSON.stringify(JSON.parse(out)));
