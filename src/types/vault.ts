export type EntryCategory = 'login' | 'note' | 'card' | 'identity';

export type SidebarSection =
  | 'all'
  | 'favorites'
  | 'totp'
  | 'login'
  | 'note'
  | 'card'
  | 'identity'
  | 'audit'
  | 'generator'
  | 'settings'
  | 'trash';

export interface CustomField {
  id: string;
  label: string;
  value: string;
  hidden: boolean;
}

export interface PasswordHistoryItem {
  password: string;
  changedAt: number;
}

export interface VaultEntry {
  id: string;
  category: EntryCategory;
  title: string;
  favorite: boolean;
  tags: string[];
  notes: string;
  customFields: CustomField[];
  createdAt: number;
  updatedAt: number;
  trashedAt?: number | null;
  /** User muted this entry in the health audit: its findings
   * are listed separately and don't affect the score. Cleared
   * automatically when the password changes. */
  auditMuted?: boolean;

  // Login fields
  username?: string;
  password?: string;
  // Set only by the health audit on duplicate entries: the
  // password value is stripped from the report and only its
  // length is reported.
  passwordLength?: number;
  /** Audit reports only: true when the (redacted) entry
   * carries a TOTP secret — the secret itself never rides
   * along, but the merge dialog needs to know which
   * duplicate holds the 2FA. */
  hasTotp?: boolean;
  passwordUpdatedAt?: number;
  passwordHistory?: PasswordHistoryItem[];
  url?: string;
  totpSecret?: string;

  // Card fields
  cardholderName?: string;
  cardNumber?: string;
  cardExpiry?: string;
  cardCvv?: string;
  cardPin?: string;

  // Identity fields
  fullName?: string;
  email?: string;
  phone?: string;
  address?: string;
  idNumber?: string;
}

export type ThemeMode = 'light' | 'dark';

export interface VaultSettings {
  theme: ThemeMode;
  palette: string; // 'classic' or a palette-stack id, device preference
  zoom: number; // 0.8–1.5, device preference (slider in Settings)
  autoLockMinutes: number; // 0 means Never
  clipboardClearSeconds: number; // default 20
  lastBackupAt?: number;
}

export interface VaultPayload {
  entries: VaultEntry[];
  settings: VaultSettings;
}

export type AuditIssueType = 'weak' | 'reused' | 'insecure-url' | 'no-2fa';

export interface AuditIssue {
  id: string;
  entryId: string;
  entryTitle: string;
  username?: string;
  url?: string;
  type: AuditIssueType;
  severity: 'critical' | 'high' | 'medium';
  title: string;
  description: string;
}

export interface DuplicateGroup {
  domain: string;
  entries: VaultEntry[];
}

export interface HealthReport {
  score: number;
  totalLogins: number;
  weakCount: number;
  reusedCount: number;
  insecureUrlCount: number;
  noTwoFactorCount: number;
  issues: AuditIssue[];
  /** Findings on entries the user muted: shown separately,
   * excluded from the counts and the score. */
  mutedIssues: AuditIssue[];
  duplicates: DuplicateGroup[];
}
