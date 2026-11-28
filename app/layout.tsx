import type { Metadata } from 'next';
import { Plus_Jakarta_Sans, JetBrains_Mono } from 'next/font/google';
import './globals.css';

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-jakarta',
  display: 'swap',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-jetbrains',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'CYBERSECURE AI — Personal Cyber-Safety Shield',
  description:
    'Privacy-first cyber-safety shield that protects everyday users from phishing, ransomware, malware, scam messages, suspicious links, and scam calls in plain language.',
  openGraph: {
    title: 'CYBERSECURE AI — Personal Cyber-Safety Shield',
    description:
      'Privacy-first cyber-safety shield protecting individuals, families, and small teams from phishing, malware, ransomware, and scams.',
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'CYBERSECURE AI — Personal Cyber-Safety Shield',
    description:
      'Privacy-first cyber-safety shield protecting individuals, families, and small teams from phishing, malware, ransomware, and scams.',
  },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html
      lang="en"
      className={`${plusJakarta.variable} ${jetbrainsMono.variable} dark`}
      suppressHydrationWarning
    >
      <body
        className="min-h-screen bg-[#F5F3F0] text-[#171412] dark:bg-[#0B0908] dark:text-[#F4EFEA] antialiased selection:bg-[#E84A1A]/25 selection:text-[#F4EFEA]"
        suppressHydrationWarning
      >
        {children}
      </body>
    </html>
  );
}
