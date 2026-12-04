# State of Container PQC Downgrades (`pqtrace` Matrix)

- **Total Container/Target Pairs Audited**: 693
- **Quantum-Safe (`X25519MLKEM768` / Hybrid PQC)**: 262
- **Silent Client Downgrades (NSA PP-26-4956 Priority #1 Exposure)**: 235
- **Priority #1 ECC Exits (Both Client & Server Classical ECC)**: 118
- **Errors / Pull Skips / Uncaptured**: 78

| Image | Target | Negotiated Group | Remote PQC | Verdict | Remediation |
|---|---|---|---|---|---|
| `node:18-slim` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:18-slim` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:18-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-alpine` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-alpine (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:22-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22.20-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22.20-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22.20-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:22.20-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:24-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:24-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:24-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `node:24-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:24-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.10-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.10-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.10-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.10-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.10-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.10-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.10-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.10-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.10-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.11-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.11-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.11-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.11-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.11-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.11-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.11-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.11-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.11-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-slim base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-alpine base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-alpine` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-alpine base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-alpine` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-alpine base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-alpine` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade python:3.12-alpine base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+). |
| `python:3.12-alpine` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-alpine` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-alpine` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-alpine` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-alpine` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `python:3.13-alpine` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.13-alpine` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ubuntu:22.04` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `ubuntu:22.04` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `azure.microsoft.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `ubuntu:22.04` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:22.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:22.04` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `ubuntu:24.04` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade ubuntu:24.04 or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM. |
| `ubuntu:24.04` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `ubuntu:25.04` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `ubuntu:25.04` | `api.sendgrid.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `ubuntu:25.04` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `azure.microsoft.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `ubuntu:25.04` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ubuntu:25.04` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.openai.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.anthropic.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `generativelanguage.googleapis.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.stripe.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.github.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `cloudflare.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `vercel.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `supabase.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.sendgrid.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `slack.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `huggingface.co:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.cohere.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.groq.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `api.mistral.ai:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `aws.amazon.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `cloud.google.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `azure.microsoft.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `discord.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `linear.app:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bullseye-slim` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bookworm-slim` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bookworm-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `slack.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:bookworm-slim` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:bookworm-slim` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:trixie-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:trixie-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:trixie-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:trixie-slim` | `api.sendgrid.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `debian:trixie-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `debian:trixie-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `debian:trixie-slim` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.19` | `api.openai.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.19` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `generativelanguage.googleapis.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.19` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `supabase.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.19` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.19` | `api.sendgrid.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.19` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `azure.microsoft.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.19` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.19 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.19` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.20` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade alpine:3.20 to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768. |
| `alpine:3.20` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.21` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `api.anthropic.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.21` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.21` | `api.sendgrid.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.21` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `azure.microsoft.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.21` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.21` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.22` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `generativelanguage.googleapis.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.22` | `api.stripe.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.22` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.22` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.22` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.22` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.22` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `azure.microsoft.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.22` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.22` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.24` | `api.openai.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.24` | `api.anthropic.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.24` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.24` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.24` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `supabase.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `alpine:3.24` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.24` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `alpine:3.24` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `alpine:3.24` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `golang:1.22-alpine` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.22-alpine` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.22-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.openai.com:443` | `X25519Kyber768Draft00` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.anthropic.com:443` | `X25519Kyber768Draft00` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `cloudflare.com:443` | `X25519Kyber768Draft00` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.groq.com:443` | `X25519Kyber768Draft00` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `api.mistral.ai:443` | `X25519Kyber768Draft00` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `discord.com:443` | `X25519Kyber768Draft00` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `linear.app:443` | `X25519Kyber768Draft00` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.23-alpine` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade golang:1.23-alpine to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default. |
| `golang:1.24-alpine` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.24-alpine` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.24-alpine` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.24-alpine` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.24-alpine` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.25-alpine` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.25-alpine` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.25-alpine` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `golang:1.25-alpine` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.25-alpine` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `eclipse-temurin:21-jre-jammy` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-jammy` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre-noble` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `eclipse-temurin:21-jre` | `api.openai.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.anthropic.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `generativelanguage.googleapis.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.stripe.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.github.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `cloudflare.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `vercel.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `supabase.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.twilio.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.sendgrid.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `slack.com:443` | `-` | false | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `huggingface.co:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.cohere.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.groq.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `api.mistral.ai:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `aws.amazon.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `cloud.google.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `azure.microsoft.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `discord.com:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `linear.app:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `eclipse-temurin:21-jre` | `sentry.io:443` | `-` | true | `NO_TLS_CAPTURED` | Error: target handshake not captured (DNS/TLS client error or timeout) |
| `rust:1.85-slim` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `generativelanguage.googleapis.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `cloudflare.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `vercel.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `supabase.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.twilio.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `huggingface.co:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.cohere.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.groq.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `api.mistral.ai:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `aws.amazon.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `cloud.google.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `azure.microsoft.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `discord.com:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `linear.app:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `rust:1.85-slim` | `sentry.io:443` | `X25519` | true | `SilentClientDowngrade` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ruby:3.3-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ruby:3.3-slim` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ruby:3.3-slim` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ruby:3.3-slim` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `ruby:3.3-slim` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `ruby:3.3-slim` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `generativelanguage.googleapis.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.stripe.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `php:8.3-cli` | `api.github.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `php:8.3-cli` | `cloudflare.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `vercel.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `supabase.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.twilio.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.sendgrid.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `php:8.3-cli` | `slack.com:443` | `X25519` | false | `Priority1EccExit` | Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs. |
| `php:8.3-cli` | `huggingface.co:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.cohere.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.groq.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `api.mistral.ai:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `aws.amazon.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `cloud.google.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `azure.microsoft.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `discord.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `linear.app:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `php:8.3-cli` | `sentry.io:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
