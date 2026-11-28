import { GoogleGenAI, Type } from '@google/genai';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';

const analyzeRequestSchema = z.object({
  mode: z.enum(['message', 'call', 'screenshot', 'url']),
  text: z.string().max(12000).optional(),
  imageBase64: z.string().max(8_000_000).optional(),
  imageMimeType: z
    .enum(['image/png', 'image/jpeg', 'image/webp'])
    .optional(),
  elderMode: z.boolean().optional(),
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = analyzeRequestSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Invalid input payload. Please check the text or image size.' },
        { status: 400 }
      );
    }

    const { mode, text, imageBase64, imageMimeType, elderMode } = parsed.data;
    if (!text?.trim() && !imageBase64) {
      return NextResponse.json(
        { error: 'Please provide text or a screenshot image to analyze.' },
        { status: 400 }
      );
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      return NextResponse.json(
        {
          error:
            'Cloud AI explanation is not configured on this server. On-device protection remains fully active.',
        },
        { status: 503 }
      );
    }

    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const toneNote = elderMode
      ? 'Use extra-clear, calm, reassuring everyday language suitable for an older adult. Avoid all technical jargon.'
      : 'Use calm, plain everyday language for non-technical users. Never be alarmist.';

    const systemInstruction = [
      'You are CYBERSECURE AI, a strictly defensive personal cyber-safety assistant.',
      'Analyze the provided message, call description, link, or screenshot for scams, phishing, impersonation, urgency pressure, OTP/PIN theft, fake courier/bank/tax/digital-arrest threats, or malware lures.',
      toneNote,
      'Return structured JSON with: verdict ("Safe" | "Suspicious" | "Dangerous"), riskScore (0-100 integer), confidence (0-100 integer), extractedText (if screenshot), summary (1-2 plain sentences), whyItMatters (1-2 plain sentences), nextSteps (2-4 concrete calm actions), and redFlags (array of {title, severity, explanation}).',
    ].join(' ');

    const parts: Array<
      | { text: string }
      | { inlineData: { mimeType: string; data: string } }
    > = [];

    if (imageBase64 && imageMimeType) {
      parts.push({
        inlineData: {
          mimeType: imageMimeType,
          data: imageBase64,
        },
      });
    }

    parts.push({
      text: `Analysis type: ${mode}. ${
        text?.trim()
          ? `User-provided content:\n${text.trim()}`
          : 'Extract all visible text from the attached screenshot and inspect it for phishing, scam tactics, fake URLs, or impersonation.'
      }`,
    });

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: { parts },
      config: {
        systemInstruction,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            verdict: { type: Type.STRING },
            riskScore: { type: Type.INTEGER },
            confidence: { type: Type.INTEGER },
            extractedText: { type: Type.STRING },
            summary: { type: Type.STRING },
            whyItMatters: { type: Type.STRING },
            nextSteps: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
            redFlags: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  title: { type: Type.STRING },
                  severity: { type: Type.STRING },
                  explanation: { type: Type.STRING },
                },
              },
            },
          },
        },
      },
    });

    const rawJson = (response.text ?? '{}').trim();
    const result = JSON.parse(rawJson);

    return NextResponse.json({ result });
  } catch (err) {
    console.error('CYBERSECURE AI /api/analyze error:', err);
    return NextResponse.json(
      {
        error:
          'Cloud AI analysis could not be reached right now. Your on-device scanner results remain available.',
      },
      { status: 502 }
    );
  }
}
