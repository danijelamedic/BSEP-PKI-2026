import { Component, OnInit } from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { CertificateResponse, CertificateService } from '../dashboard/certificate.service';

@Component({
  selector: 'app-admin-dashboard',
  templateUrl: './admin-dashboard.component.html',
  styleUrls: ['./admin-dashboard.component.scss']
})
export class AdminDashboardComponent implements OnInit {
  activeSection: 'pregled' | 'sertifikati' | 'korisnici' = 'pregled';
  userName = 'Administrator';

  isLoadingCertificates = false;
  isSubmitting = false;
  error = '';
  success = '';
  certificates: CertificateResponse[] = [];
  form: FormGroup;
  readonly availableKeyUsages = [
    { value: 'KEY_CERT_SIGN', label: 'Key Cert Sign' },
    { value: 'CRL_SIGN', label: 'CRL Sign' }
  ];

  get totalCerts(): number { return this.certificates.length; }
  get activeCerts(): number { return this.certificates.filter(c => !c.revoked).length; }
  get revokedCerts(): number { return this.certificates.filter(c => c.revoked).length; }
  get rootCerts(): number { return this.certificates.filter(c => c.certType === 'ROOT').length; }

  constructor(
    private authService: AuthService,
    private router: Router,
    private fb: FormBuilder,
    private certificateService: CertificateService
  ) {
    this.form = this.fb.group({
      commonName: ['', Validators.required],
      organization: ['', Validators.required],
      organizationalUnit: [''],
      country: ['', [Validators.required, Validators.minLength(2), Validators.maxLength(2)]],
      validityYears: [5, [Validators.required, Validators.min(1)]],
      keyUsages: [[]],
      subjectKeyIdentifier: [false],
      authorityKeyIdentifier: [false]
    });
  }

  ngOnInit(): void {
    this.userName = this.authService.getUserName();
    this.loadCertificates();
  }

  setSection(s: typeof this.activeSection): void {
    this.activeSection = s;
  }

  goHome(): void {
    this.router.navigate(['/']);
  }

  logout(): void {
    this.authService.logout();
    this.router.navigate(['/login']);
  }

  createRootCertificate(): void {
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
      country: this.form.value.country?.trim().toUpperCase() ?? '',
      keyUsages: this.form.value.keyUsages ?? [],
      subjectKeyIdentifier: this.form.value.subjectKeyIdentifier ?? false,
      authorityKeyIdentifier: this.form.value.authorityKeyIdentifier ?? false
    };

    this.certificateService.createRootCertificate(payload).subscribe({
      next: (certificate) => {
        this.success = `Root sertifikat "${certificate.commonName}" je uspešno kreiran.`;
        this.form.reset({
          commonName: '',
          organization: '',
          organizationalUnit: '',
          country: '',
          validityYears: 5,
          keyUsages: [],
          subjectKeyIdentifier: false,
          authorityKeyIdentifier: false
        });
        this.loadCertificates();
        this.isSubmitting = false;
      },
      error: (err) => {
        this.error = err?.error?.error || err?.error?.message || 'Došlo je do greške pri kreiranju root sertifikata.';
        this.isSubmitting = false;
      }
    });
  }

  downloadCertificate(serial: string, commonName: string): void {
    this.certificateService.downloadCertificate(serial).subscribe({
      next: (blob) => {
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${commonName}.crt`;
        a.click();
        window.URL.revokeObjectURL(url);
      },
      error: () => {
        this.error = 'Greška pri preuzimanju sertifikata.';
      }
    });
  }

  loadCertificates(): void {
    this.isLoadingCertificates = true;
    this.certificateService.getAllCertificates().subscribe({
      next: (certificates) => {
        this.certificates = [...certificates].sort(
          (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
        );
        this.isLoadingCertificates = false;
      },
      error: () => {
        this.error = 'Nije moguće učitati sertifikate.';
        this.isLoadingCertificates = false;
      }
    });
  }

  certTypeLabel(type: string): string {
    const labels: Record<string, string> = { ROOT: 'Root CA', INTERMEDIATE: 'Intermediate', END_ENTITY: 'End-Entity' };
    return labels[type] ?? type;
  }

  formatDate(dateStr: string): string {
    return new Date(dateStr).toLocaleDateString('sr-RS', { day: '2-digit', month: '2-digit', year: 'numeric' });
  }

  onKeyUsageChange(keyUsage: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    const currentValues: string[] = this.form.value.keyUsages ?? [];

    if (checked) {
      this.form.patchValue({ keyUsages: [...new Set([...currentValues, keyUsage])] });
      return;
    }

    this.form.patchValue({ keyUsages: currentValues.filter(value => value !== keyUsage) });
  }

  isKeyUsageSelected(keyUsage: string): boolean {
    const currentValues: string[] = this.form.value.keyUsages ?? [];
    return currentValues.includes(keyUsage);
  }
}
