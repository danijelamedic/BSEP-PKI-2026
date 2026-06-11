export interface PasswordShare {
  id: number;
  userId: number;
  encryptedPassword: string;
  encryptionAlgorithm: string;
}

export interface PasswordEntry {
  id?: number;
  siteName: string;
  siteUrl?: string;
  username: string;
  notes?: string;
  encryptedPassword?: string;
  encryptionAlgorithm?: string;
  shares?: PasswordShare[];
  decryptedPassword?: string;
  selectedUserId?: number;
  isSharing?: boolean;
}

export interface UserOption {
  id: number;
  email: string;
  firstName: string;
  lastName: string;
}