export interface PasswordEntry {
  siteName: string;
  siteUrl?: string;
  username: string;
  notes?: string;
  encryptedPassword: string;
  encryptionAlgorithm: string;
}