import { Component } from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { CertificateResponse, CertificateService } from '../dashboard/certificate.service';

@Component({
  selector: 'app-admin-dashboard',
  templateUrl: './admin-dashboard.component.html',
  styleUrls: ['./admin-dashboard.component.scss']
})
export class AdminDashboardComponent {
  hasAccess = false;
  isLoadingCertificates = false;
  isSubmitting = false;
  error = '';
  success = '';
  certificates: CertificateResponse[] = [];
  form: FormGroup;

  constructor(
    private authService: AuthService,
    private router: Router,
    private fb: FormBuilder,
    private certificateService: CertificateService
  ) {
    this.hasAccess = this.authService.isAdmin();
    this.form = this.fb.group({
      commonName: ['', Validators.required],
      organization: ['', Validators.required],
      organizationalUnit: [''],
      country: [''],
      validityYears: [5, [Validators.required, Validators.min(1)]]
    });

    if (this.hasAccess) {
      this.loadCertificates();
    }
  }

  logout(): void {
    this.authService.logout();
    this.router.navigate(['/login']);
  }

  createRootCertificate(): void {
    if (!this.hasAccess) {
      this.error = 'Nemate administratorska prava za pristup ovoj stranici.';
      return;
    }

    if (this.form.invalid || this.isSubmitting) {
      this.form.markAllAsTouched();
      return;
    }

    this.isSubmitting = true;
    this.error = '';
    this.success = '';

    const payload = {
      ...this.form.value,
      organizationalUnit: this.form.value.organizationalUnit?.trim() ?? '',
      country: this.form.value.country?.trim().toUpperCase() ?? ''
    };

    this.certificateService.createRootCertificate(payload).subscribe({
      next: (certificate) => {
        this.success = `Root sertifikat "${certificate.commonName}" je uspesno kreiran.`;
        this.form.reset({
          commonName: '',
          organization: '',
          organizationalUnit: '',
          country: '',
          validityYears: 5
        });
        this.loadCertificates();
        this.isSubmitting = false;
      },
      error: (err) => {
        this.error = err?.error?.error || err?.error || 'Doslo je do greske pri kreiranju root sertifikata.';
        this.isSubmitting = false;
      }
    });
  }

  private loadCertificates(): void {
    this.isLoadingCertificates = true;
    this.certificateService.getAllCertificates().subscribe({
      next: (certificates) => {
        this.certificates = [...certificates].sort(
          (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
        );
        this.isLoadingCertificates = false;
      },
      error: () => {
        this.error = 'Nije moguce ucitati sertifikate.';
        this.isLoadingCertificates = false;
      }
    });
  }
}
