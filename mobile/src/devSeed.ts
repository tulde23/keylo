// Debug builds only (Settings → DEVELOPER): fills the vault with made-up secrets of every type (a few duplicates among them, for Doctor), so
// screens can be tried with realistic data. Nothing here is real: names, numbers and keys are fake,
// and the ID pictures are marked SAMPLE.
import { errorText, getVault } from './keylo';
import { licenseBack, licenseFront, passport, ssnCard } from './devSamplePhotos';

type Sample = { name: string; folder?: string; type?: string; fields: Record<string, string>; notes?: string };

const SAMPLES: Sample[] = [
  { name: 'github', folder: 'work/dev', type: 'login', fields: { username: 'alex-sample', password: 'gh-Sample-9f3k2!', url: 'https://github.com', totp: 'JBSWY3DPEHPK3PXP' } },
  // Duplicates for Doctor: the same login saved again with another password and sign-in page, and an exact copy.
  { name: 'github-old', folder: 'archive', type: 'login', fields: { username: 'alex-sample', password: 'gh-Old-Sample-1!', url: 'https://github.com/login' }, notes: 'Saved from the old laptop.' },
  { name: 'netflix', folder: 'archive', type: 'login', fields: { username: 'alex@example.com', password: 'Couch-Potato-42', url: 'https://netflix.com' } },
  { name: 'aws-console', folder: 'work/aws', type: 'login', fields: { username: 'alex@example.com', password: 'Aws-Sample-77x!', url: 'https://console.aws.amazon.com' } },
  { name: 'netflix', folder: 'personal', type: 'login', fields: { username: 'alex@example.com', password: 'Couch-Potato-42', url: 'https://netflix.com' } },
  { name: 'bank-portal', folder: 'personal/finance', type: 'login', fields: { username: 'alexsample', password: 'Bank-Sample-2026!', url: 'https://bank.example.com' } },
  { name: 'openai', folder: 'work/ai', type: 'api_key', fields: { secret: 'sk-sample-000000000000000000000000', endpoint: 'https://api.openai.com/v1' } },
  { name: 'stripe-test', folder: 'work/payments', type: 'api_key', fields: { key_id: 'acct_sample', secret: 'sk_test_sample_0000000000000000', endpoint: 'https://api.stripe.com' } },
  { name: 'aws-deploy', folder: 'work/aws', type: 'api_key', fields: { key_id: 'AKIASAMPLE00000000', secret: 'sampleSecretKey0000000000000000000000000' } },
  { name: 'wifi-guest', folder: 'home', type: 'password', fields: { password: 'guest-network-123' } },
  { name: 'wifi-guest-copy', folder: 'home', type: 'password', fields: { password: 'guest-network-123' } },
  { name: 'orders-db', folder: 'work/databases', type: 'database', fields: { engine: 'postgres', host: 'db.example.internal', port: '5432', database: 'orders', username: 'orders_app', password: 'pg-Sample-pass' } },
  { name: 'cache', folder: 'work/databases', type: 'database', fields: { engine: 'redis', host: 'cache.example.internal', port: '6379', password: 'redis-sample' } },
  { name: 'deploy-key', folder: 'work/dev', type: 'ssh_key', fields: { username: 'deploy', host: 'build.example.com', private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nSAMPLE-NOT-A-REAL-KEY\n-----END OPENSSH PRIVATE KEY-----', public_key: 'ssh-ed25519 AAAASAMPLE deploy@example' } },
  { name: 'staging-server', folder: 'work/servers', type: 'server', fields: { url: 'https://staging.example.com', username: 'admin', password: 'Stage-Sample-1', admin_url: 'https://staging.example.com/admin' } },
  { name: 'personal-email', folder: 'personal', type: 'email_account', fields: { email: 'alex@example.com', password: 'Mail-Sample-55', imap_server: 'imap.example.com', imap_port: '993', smtp_server: 'smtp.example.com', smtp_port: '587' } },
  { name: 'photo-editor', folder: 'personal/software', type: 'software_license', fields: { license_key: 'SAMPLE-1234-5678-ABCD', licensed_to: 'Alex Sample', product: 'Photo Editor Pro', version: '12' } },
  { name: 'home-router', folder: 'home', type: 'wireless_router', fields: { network_name: 'Sample-Home', password: 'router-Sample-88', security: 'WPA3', admin_url: 'http://192.168.1.1', admin_password: 'admin-sample' } },
  { name: 'hardware-wallet', folder: 'personal/finance', type: 'crypto_wallet', fields: { recovery_phrase: 'sample sample sample sample sample sample sample sample sample sample sample sample', address: '0xSAMPLE0000000000000000000000000000000000', network: 'Ethereum' } },
  { name: 'lease-terms', folder: 'home', type: 'document', fields: { contents: 'Sample lease: 12 months, renews January 1. Landlord: Sample Properties.', file_name: 'lease.txt' } },
  { name: 'travel-card', folder: 'personal/finance', type: 'credit_card', fields: { number: '4111111111111111', cardholder: 'ALEX SAMPLE', expiry: '08/29', cvv: '123', brand: 'Visa' } },
  { name: 'business-card', folder: 'work/payments', type: 'credit_card', fields: { number: '5555555555554444', cardholder: 'ALEX SAMPLE', expiry: '11/28', cvv: '456', brand: 'Mastercard' } },
  { name: 'checking', folder: 'personal/finance', type: 'bank_account', fields: { account_number: '000123456789', account_holder: 'Alex Sample', bank: 'Sample Bank', routing_number: '011000015' } },
  { name: 'alex', folder: 'personal/ids', type: 'identity', fields: { first_name: 'Alex', middle_name: 'Jordan', last_name: 'Sample', address: '123 Sample Street, Springfield, ST 00000', license_front: licenseFront, license_back: licenseBack, passport, ssn_card: ssnCard } },
  { name: 'home', folder: 'personal', type: 'web_profile', fields: { full_name: 'Alex Sample', email: 'alex@example.com', phone: '555-0100', address_line1: '123 Sample Street', city: 'Springfield', region: 'ST', postal_code: '00000', country: 'United States' } },
  { name: 'sam', folder: 'personal/ids', type: 'identity', fields: { first_name: 'Sam', last_name: 'Sample', address: '123 Sample Street, Springfield, ST 00000', passport } },
  { name: 'door-code', folder: 'home', type: 'note', fields: { note: 'Front door: 4-8-1-5. Garage: hold the button for 3 seconds.' } },
  { name: 'recovery-codes', folder: 'work/dev', type: 'note', fields: { note: 'SAMPLE-0001\nSAMPLE-0002\nSAMPLE-0003\nSAMPLE-0004' } },
  { name: 'gym-locker', fields: { value: '27-14-03' }, notes: 'Combination for locker 112.' },
];

/** Adds the samples that aren't there yet: how many were added, and the first failure, if any. */
export function seedSampleVault(): { added: number; error?: string } {
  const vault = getVault();
  let added = 0;
  let error: string | undefined;
  for (const s of SAMPLES) {
    try {
      vault.add({ name: s.name, folder: s.folder, typeId: s.type, fields: new Map(Object.entries(s.fields)), notes: s.notes });
      added++;
    } catch (e) {
      error ??= `${s.name}: ${errorText(e)}`;
    }
  }
  return { added, error };
}
