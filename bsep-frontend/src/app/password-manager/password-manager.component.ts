import { Component, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { PasswordManagerService } from './password-manager.service';
import { PasswordEntry, UserOption } from './password-entry.model';
import { AuthService } from '../auth/auth.service';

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
    encryptionAlgorithm: 'RSA-OAEP'
  };

  entries: PasswordEntry[] = [];
  users: UserOption[] = [];

  successMessage = '';
  errorMessage = '';
  privateKeyPem = '';

  constructor(
    private router: Router,
    private passwordService: PasswordManagerService,
    private authService: AuthService
  ) {}

  ngOnInit(): void {
    this.loadEntries();
    this.loadUsers();
  }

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

      const userId = this.authService.getUserId();

      if (!userId) {
        this.errorMessage = 'Nije pronađen ID ulogovanog korisnika.';
        this.successMessage = '';
        return;
      }

      const publicKeyPem = await this.getPublicKeyForUser(userId);
      const encrypted = await this.encryptPassword(plainPassword, publicKeyPem);

      const payload = {
        ...this.entry,
        encryptedPassword: encrypted,
        encryptionAlgorithm: 'RSA-OAEP'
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
            encryptionAlgorithm: 'RSA-OAEP'
          };

          this.loadEntries();
        },
        error: () => {
          this.errorMessage = 'Došlo je do greške pri čuvanju lozinke.';
          this.successMessage = '';
        }
      });

    } catch (e) {
      console.error(e);
      this.errorMessage = 'Greška pri enkripciji.';
      this.successMessage = '';
    }
  }

  loadEntries(): void {
    this.passwordService.getAll().subscribe({
      next: ownedEntries => {
        this.passwordService.getSharedEntries().subscribe({
          next: sharedEntries => {
            this.entries = [...ownedEntries, ...sharedEntries]
              .filter((entry, index, array) =>
                array.findIndex(e => e.id === entry.id) === index
              );
          },
          error: () => {
            this.errorMessage = 'Greška pri učitavanju podeljenih lozinki.';
          }
        });
      },
      error: () => {
        this.errorMessage = 'Greška pri učitavanju lozinki.';
      }
    });
  }

  loadUsers(): void {
    this.passwordService.getUsers().subscribe({
      next: (data) => {
        this.users = data;
      },
      error: (err) => {
        console.error(err);
      }
    });
  }

  async shareEntry(entry: PasswordEntry): Promise<void> {
    if (!entry.id) {
      this.errorMessage = 'Nije pronađen ID lozinke.';
      this.successMessage = '';
      return;
    }

    if (!entry.selectedUserId) {
      this.errorMessage = 'Izaberite korisnika za deljenje.';
      this.successMessage = '';
      return;
    }

    if (!entry.decryptedPassword) {
      this.errorMessage = 'Prvo prikažite/dešifrujte lozinku, pa je onda podelite.';
      this.successMessage = '';
      return;
    }

    try {
      entry.isSharing = true;

      this.passwordService.getUserPublicKey(entry.selectedUserId).subscribe({
        next: async (publicKeyPem) => {
          try {
            const encryptedForTarget = await this.encryptPassword(
              entry.decryptedPassword as string,
              publicKeyPem
            );

            const payload = {
              userId: entry.selectedUserId,
              encryptedPassword: encryptedForTarget,
              encryptionAlgorithm: 'RSA-OAEP'
            };

            this.passwordService.sharePassword(entry.id as number, payload).subscribe({
              next: () => {
                this.successMessage = 'Lozinka je uspešno podeljena.';
                this.errorMessage = '';
                entry.isSharing = false;
                entry.selectedUserId = undefined;
                this.loadEntries();
              },
              error: (err) => {
                console.error(err);
                this.errorMessage = 'Greška pri deljenju lozinke.';
                this.successMessage = '';
                entry.isSharing = false;
              }
            });
          } catch (e) {
            console.error(e);
            this.errorMessage = 'Greška pri enkripciji za izabranog korisnika.';
            this.successMessage = '';
            entry.isSharing = false;
          }
        },
        error: (err) => {
          console.error(err);
          this.errorMessage = 'Korisnik nema validan end-entity sertifikat ili public key nije dostupan.';
          this.successMessage = '';
          entry.isSharing = false;
        }
      });
    } catch (e) {
      console.error(e);
      this.errorMessage = 'Greška pri deljenju lozinke.';
      this.successMessage = '';
      entry.isSharing = false;
    }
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

  private async encryptPassword(password: string, publicKeyPem: string): Promise<string> {
    const publicKey = await this.importPublicKey(publicKeyPem);
    const encoded = new TextEncoder().encode(password);

    const encrypted = await window.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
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
      this.successMessage = '';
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

      const myShare = entry.shares?.[0];
      const encryptedPassword = myShare?.encryptedPassword;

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

  private getPublicKeyForUser(userId: number): Promise<string> {
    return new Promise((resolve, reject) => {
      this.passwordService.getUserPublicKey(userId).subscribe({
        next: (publicKeyPem) => resolve(publicKeyPem),
        error: (err) => reject(err)
      });
    });
  }
}