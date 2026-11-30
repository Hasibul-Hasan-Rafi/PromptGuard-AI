# @promptguard/sdk

Official JavaScript & TypeScript SDK for **PromptGuard-AI Enterprise Prompt Injection Detection**.

Zero external runtime dependencies. Runs in Node.js (18+) and modern browsers.

## Installation

```bash
npm install @promptguard/sdk
```

## Quick Start

```javascript
import { PromptGuardClient } from '@promptguard/sdk';

const client = new PromptGuardClient({ apiKey: 'pg_live_your_key_here' });

const result = await client.scan('User prompt to inspect');
if (result.isBlocked) {
  console.warn(`Injection blocked! Risk: ${result.riskScore}`);
} else {
  console.log('Prompt allowed');
}
```

## Webhook Verification (Node.js)

```javascript
import { verifyWebhookSignature } from '@promptguard/sdk';

const isValid = verifyWebhookSignature(
  rawBody,
  req.headers['x-promptguard-signature'],
  'whsec_your_signing_secret'
);
```
