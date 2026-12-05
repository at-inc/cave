// Slack Block Kit pieces for the bot (DESIGN D8). Only the block types the bot uses, with Slack's
// size limits applied here so a long value can never make a whole message fail.
//
// Callers pass mrkdwn that is already escaped (see bot.ts `esc`) and URLs that passed `safeUrl`.
// Header text is plain_text: callers build it from validated ids and fixed copy only.

export type Mrkdwn = { type: 'mrkdwn'; text: string };
export type PlainText = { type: 'plain_text'; text: string; emoji: true };
export type Button = { type: 'button'; text: PlainText; url: string; action_id: string; style?: 'primary' | 'danger' };
export type Block =
  | { type: 'header'; text: PlainText }
  | { type: 'section'; text: Mrkdwn }
  | { type: 'section'; fields: Mrkdwn[] }
  | { type: 'context'; elements: Mrkdwn[] }
  | { type: 'actions'; elements: Button[] }
  | { type: 'divider' };

/** A chat message: Block Kit blocks, and `text` for notifications and clients that cannot show blocks. */
export type Message = { text: string; blocks: Block[] };

// Slack's limits (https://docs.slack.dev/reference/block-kit): header 150, section text 3000,
// field 2000 (at most 10), context element 2000 (at most 10), button text 75, button url 3000.
const LIMITS = { header: 150, section: 3000, field: 2000, fields: 10, context: 2000, button: 75, url: 3000, blocks: 50 };

export function clip(s: string, n: number): string {
  return s.length <= n ? s : s.slice(0, n - 1) + '…';
}

export const header = (text: string): Block => ({ type: 'header', text: { type: 'plain_text', text: clip(text, LIMITS.header), emoji: true } });
export const section = (text: string): Block => ({ type: 'section', text: { type: 'mrkdwn', text: clip(text, LIMITS.section) } });
export const divider = (): Block => ({ type: 'divider' });

/** Two-column facts: each field is a bold label over its value. */
export function fields(pairs: [label: string, value: string][]): Block {
  return {
    type: 'section',
    fields: pairs.slice(0, LIMITS.fields).map(([label, value]) => ({ type: 'mrkdwn', text: clip(`*${label}*\n${value}`, LIMITS.field) })),
  };
}

export function context(...lines: string[]): Block {
  return { type: 'context', elements: lines.slice(0, 10).map((text) => ({ type: 'mrkdwn', text: clip(text, LIMITS.context) })) };
}

/** A link button. `url` must already be validated; buttons without one are left out. */
export function button(label: string, url: string | undefined, actionId: string, style?: 'primary' | 'danger'): Button | undefined {
  if (!url || url.length > LIMITS.url) return undefined;
  return { type: 'button', text: { type: 'plain_text', text: clip(label, LIMITS.button), emoji: true }, url, action_id: actionId, ...(style ? { style } : {}) };
}

/** An actions block with the buttons that have a URL, or nothing. */
export function actions(...buttons: (Button | undefined)[]): Block[] {
  const b = buttons.filter((x): x is Button => x !== undefined);
  return b.length ? [{ type: 'actions', elements: b }] : [];
}

export function message(text: string, blocks: Block[]): Message {
  return { text: clip(text, 3000), blocks: blocks.slice(0, LIMITS.blocks) };
}

/**
 * The whole message as mrkdwn text: for `--print`, and the fallback post when Slack refuses the
 * blocks. Every piece is already escaped, so this adds only Slack's own markup.
 */
export function renderText(m: Message): string {
  const out: string[] = [];
  for (const b of m.blocks) {
    switch (b.type) {
      case 'header':
        out.push(`*${b.text.text}*`);
        break;
      case 'section':
        if ('text' in b) out.push(b.text.text);
        else out.push(b.fields.map((f) => f.text.replace('\n', ': ')).join('\n'));
        break;
      case 'context':
        out.push(b.elements.map((e) => e.text).join('\n'));
        break;
      case 'actions':
        out.push(b.elements.map((e) => `<${e.url}|${e.text.text}>`).join(' · '));
        break;
      case 'divider':
        break;
    }
  }
  return out.join('\n');
}
