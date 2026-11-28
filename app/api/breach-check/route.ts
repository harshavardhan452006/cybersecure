import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';

const prefixSchema = z.object({
  prefix: z
    .string()
    .regex(/^[0-9A-Fa-f]{5}$/, 'Prefix must be exactly 5 hexadecimal characters.'),
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = prefixSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Invalid k-anonymity hash prefix.' },
        { status: 400 }
      );
    }

    const prefix = parsed.data.prefix.toUpperCase();
    const upstream = await fetch(
      `https://api.pwnedpasswords.com/range/${prefix}`,
      {
        headers: {
          'Add-Padding': 'true',
          'User-Agent': 'CyberSecureAI-DefensiveShield/1.0',
        },
        cache: 'no-store',
      }
    );

    if (!upstream.ok) {
      return NextResponse.json(
        { error: 'Breach lookup service temporarily unavailable.' },
        { status: 502 }
      );
    }

    const text = await upstream.text();
    return NextResponse.json({
      prefix,
      rangeText: text,
      privacyNote:
        'Only the first 5 characters of the SHA-1 hash were transmitted (k-anonymity). Your password never left your device.',
    });
  } catch (err) {
    console.error('CYBERSECURE AI /api/breach-check error:', err);
    return NextResponse.json(
      { error: 'Could not reach HaveIBeenPwned k-anonymity range service.' },
      { status: 502 }
    );
  }
}
