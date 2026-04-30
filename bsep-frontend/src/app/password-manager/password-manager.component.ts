import { Component, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { PasswordManagerService } from './password-manager.service';
import { PasswordEntry } from './password-entry.model';
import { PUBLIC_KEY_PEM } from './public-key';

@Component({
  selector: 'app-password-manager',
  templateUrl: './password-manager.component.html',
  styleUrls: ['./password-manager.component.scss']
})
export class PasswordManagerComponent implements OnInit {

  entry: PasswordEntry = {
    siteName: '',
    siteUrl: '',
    username: '',
    notes: '',
    encryptedPassword: '',
    encryptionAlgorithm: 'RSA'
  };

  entries: PasswordEntry[] = [];
  successMessage = '';
  errorMessage = '';
  privateKeyPem = '';

  constructor(
    private router: Router,
    private passwordService: PasswordManagerService
  ) {}

  goBack(): void {
    this.router.navigate(['/dashboard']);
  }

  async save(): Promise<void> {
    try {
      const plainPassword = this.entry.encryptedPassword;

    if (!this.entry.siteName || !this.entry.username || !plainPassword) {
      this.errorMessage = 'Popunite sva obavezna polja.';
      this.successMessage = '';
      return;
    }

    const encrypted = await this.encryptPassword(plainPassword);

      const payload = {
        ...this.entry,
        encryptedPassword: encrypted,
        encryptionAlgorithm: 'RSA'
      };

      this.passwordService.create(payload).subscribe({
        next: () => {
          this.successMessage = 'Lozinka je uspešno sačuvana.';
          this.errorMessage = '';

          this.entry = {
            siteName: '',
            siteUrl: '',
            username: '',
            notes: '',
            encryptedPassword: '',
            encryptionAlgorithm: 'RSA'
          };
          this.loadEntries();
        },
        error: () => {
          this.errorMessage = 'Došlo je do greške pri čuvanju lozinke.';
          this.successMessage = '';
        }
      });

    } catch (e) {
      this.errorMessage = 'Greška pri enkripciji.';
    }
  }

  ngOnInit(): void {
    this.loadEntries();
  }

  loadEntries(): void {
    this.passwordService.getAll().subscribe({
      next: (data) => {
        this.entries = data;
      },
      error: (err) => {
        console.error(err);
      }
    });
  }

  private async importPublicKey(pem: string): Promise<CryptoKey> {
    const binaryDer = this.pemToArrayBuffer(pem);

    return await window.crypto.subtle.importKey(
      'spki',
      binaryDer,
      {
        name: 'RSA-OAEP',
        hash: 'SHA-256'
      },
      true,
      ['encrypt']
    );
  }

  private pemToArrayBuffer(pem: string): ArrayBuffer {
    const base64 = pem
      .replace('-----BEGIN PUBLIC KEY-----', '')
      .replace('-----END PUBLIC KEY-----', '')
      .replace(/\s/g, '');

    const binary = window.atob(base64);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    return bytes.buffer;
  }

  private async encryptPassword(password: string): Promise<string> {
    const publicKey = await this.importPublicKey(PUBLIC_KEY_PEM);

    const encoded = new TextEncoder().encode(password);

    const encrypted = await window.crypto.subtle.encrypt(
      {
        name: 'RSA-OAEP'
      },
      publicKey,
      encoded
    );

    return btoa(String.fromCharCode(...new Uint8Array(encrypted)));
  }

  onPrivateKeySelected(event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];

    if (!file) {
      return;
    }

    const reader = new FileReader();

    reader.onload = () => {
      this.privateKeyPem = reader.result as string;
      this.successMessage = 'Privatni ključ je učitan.';
      this.errorMessage = '';
    };

    reader.onerror = () => {
      this.errorMessage = 'Greška pri učitavanju privatnog ključa.';
    };

    reader.readAsText(file);
  }

  async decryptEntry(entry: PasswordEntry): Promise<void> {
    if (!this.privateKeyPem) {
      this.errorMessage = 'Prvo izaberite privatni ključ.';
      this.successMessage = '';
      return;
    }

    try {
      const privateKey = await this.importPrivateKey(this.privateKeyPem);
      const encryptedPassword = entry.shares?.[0]?.encryptedPassword;

      if (!encryptedPassword) {
        this.errorMessage = 'Za ovaj unos ne postoji enkriptovana lozinka.';
        this.successMessage = '';
        return;
      }

      const encryptedBytes = this.base64ToArrayBuffer(encryptedPassword);

      const decrypted = await window.crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        privateKey,
        encryptedBytes
      );

      entry.decryptedPassword = new TextDecoder().decode(decrypted);
      this.errorMessage = '';
    } catch (e) {
      console.error(e);
      this.errorMessage = 'Dekripcija nije uspela. Proverite da li je izabran odgovarajući privatni ključ.';
      this.successMessage = '';
    }
  }

  private async importPrivateKey(pem: string): Promise<CryptoKey> {
    const binaryDer = this.privateKeyPemToArrayBuffer(pem);

    return await window.crypto.subtle.importKey(
      'pkcs8',
      binaryDer,
      {
        name: 'RSA-OAEP',
        hash: 'SHA-256'
      },
      true,
      ['decrypt']
    );
  }

  private privateKeyPemToArrayBuffer(pem: string): ArrayBuffer {
    const base64 = pem
      .replace('-----BEGIN PRIVATE KEY-----', '')
      .replace('-----END PRIVATE KEY-----', '')
      .replace(/\s/g, '');

    const binary = window.atob(base64);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    return bytes.buffer;
  }

  private base64ToArrayBuffer(base64: string): ArrayBuffer {
    const binary = window.atob(base64);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    return bytes.buffer;
  }

  hidePassword(entry: PasswordEntry): void {
    entry.decryptedPassword = undefined;
  }
}