/** Completion reporting only, never input authority. After the sole Enter, a
 * capture containing any of these strings is a question Claude is asking, and
 * the launch blocks: no subsequent key may be sent. One list, the only one.
 * See docs/launch-prompt-completion.md. */
export const CLAUDE_QUESTION_MARKERS = Object.freeze([
  'Accessing workspace:',
  'Quick safety check:',
  'Yes, I trust this folder',
  'No, continue without these permissions',
  'No, exit',
  'WARNING: Loading development channels',
  'I am using this for local development',
  'Managed settings require approval',
  'Yes, I trust these settings',
  'No, exit Claude Code',
  'Do you want to use this API key?',
  'Detected a custom API key in your environment',
  'Select login method:',
  'Do you want to proceed?',
  'Do you want to allow this connection?',
  'Waiting for permission…',
  'Enter to confirm',
  'Esc to cancel',
  'esc to cancel',
  'Enter to select',
  'Esc to exit',
]);

/** What Claude asks on its first screens, in fixed words for a person: never text of the screen. */
const FIRST_QUESTIONS = Object.freeze([
  ['Choose the text style', 'how its text should look, its first question on a new computer'],
  ['Select login method', 'you to sign in'],
  ['Trust this folder?', 'whether you trust the folder that the agent runs in'],
  ['Yes, I trust this folder', 'whether you trust the folder that the agent runs in'],
  ['custom API key', 'whether to use the API key that is set on this computer'],
]);
export const claudeAsks = text => FIRST_QUESTIONS.find(([marker]) => text.includes(marker))?.[1] ?? null;

// Ordinary shortcut/interrupt hints are simply not markers; do not broaden
// this into a generic '?' or Esc rule.
export const hasClaudeQuestionMarker = text => CLAUDE_QUESTION_MARKERS.some(marker => text.includes(marker));
