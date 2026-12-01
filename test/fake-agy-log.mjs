// What agy 1.5.21 writes to its log file (cli.log, or log/acp-server-*.log for `agy acp`) when
// Google blocks the account. Shape copied from a real cli.log; the link is made up.
import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

export const FAKE_VALIDATION_URL = 'https://accounts.google.com/v3/signin/continue?plt=FAKE123&flowName=VerifyAccount';

export function writeAgyBlockLog(file) {
  mkdirSync(path.dirname(file), { recursive: true });
  const body = JSON.stringify(
    {
      error: {
        code: 403,
        message: 'Verify your account to continue.',
        status: 'PERMISSION_DENIED',
        details: [
          {
            '@type': 'type.googleapis.com/google.rpc.ErrorInfo',
            reason: 'VALIDATION_REQUIRED',
            domain: 'cloudcode-pa.googleapis.com',
            metadata: {
              validation_error_message: 'Verify your account to continue.',
              validation_url_link_text: 'Verify your account',
              validation_url: FAKE_VALIDATION_URL,
              validation_learn_more_link_text: 'Learn more',
              validation_learn_more_url: 'https://support.google.com/accounts?p=al_alert',
            },
          },
          {
            '@type': 'type.googleapis.com/google.rpc.Help',
            links: [{ description: 'Verify your account', url: FAKE_VALIDATION_URL }],
          },
        ],
      },
    },
    null,
    2,
  );
  const lines = [
    'W1201 15:29:59.112252     183 server_oauth.go:133] Account ineligible: Your current account is not eligible for Antigravity. Verify your account to continue.',
    'I1201 15:29:59.114669     183 model_config_manager.go:375] unrelated line',
    `I1201 15:30:00.049713    1152 http_helpers.go:1053] Failed to make code assist backend request (https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary): ${body}`,
    'E1201 15:30:00.050230    1152 errorreport.go:282] PERMISSION_DENIED (code 403): Verify your account to continue.',
    '',
  ];
  appendFileSync(file, lines.join('\n'));
}
