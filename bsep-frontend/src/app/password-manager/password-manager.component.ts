import { Component, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { PasswordManagerService } from './password-manager.service';
import { PasswordEntry } from './password-entry.model';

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

  constructor(
    private router: Router,
    private passwordService: PasswordManagerService
  ) {}

  goBack(): void {
    this.router.navigate(['/dashboard']);
  }

  save(): void {
    this.errorMessage = '';
    this.successMessage = '';

    if (!this.entry.siteName || !this.entry.username || !this.entry.encryptedPassword) {
      this.errorMessage = 'Popunite sva obavezna polja.';
      return;
    }

    this.passwordService.create(this.entry).subscribe({
      next: () => {
        this.successMessage = 'Lozinka je uspešno sačuvana!';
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
      }
    });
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
}