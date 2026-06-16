import { Component, OnInit } from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { CertificateResponse, CertificateService } from '../dashboard/certificate.service';
import { AdminService } from '../admin.service';
import { CertificateTemplateService } from '../templates/certificate-template.service';
import { CertificateTemplateResponse } from '../templates/certificate-template.model';

@Component({
  selector: 'app-admin-dashboard',
  templateUrl: './admin-dashboard.component.html',
  styleUrls: ['./admin-dashboard.component.scss']
})
export class AdminDashboardComponent implements OnInit {
  activeSection: 'pregled' | 'sertifikati' | 'korisnici' | 'profil' = 'pregled';
  userName = 'Administrator';
  twoFactorEnabled = false;
  twoFactorLoading = false;
  twoFactorSetup: { qrCodeImage?: string } | null = null;
  twoFactorCode = '';
  twoFactorDisableCode = '';
  twoFactorMessage = '';
  twoFactorError = '';

  isLoadingCertificates = false;
  isSubmitting = false;
  isSubmittingIntermediate = false;
  isSubmittingEndEntity = false;
  isSubmittingCaUser = false;
  error = '';
  success = '';
  certificates: CertificateResponse[] = [];
  selectedCertificate: CertificateResponse | null = null;
  selectedCertificateDetails: CertificateResponse | null = null;
  form: FormGroup;
  intermediateForm: FormGroup;
  endEntityForm: FormGroup;
  caUserForm: FormGroup;

  // --- NOVO: šabloni ---
  templates: CertificateTemplateResponse[] = [];
  selectedIntermediateTemplateId: number | null = null;
  selectedEndEntityTemplateId: number | null = null;

  readonly caKeyUsages = [
    { value: 'KEY_CERT_SIGN', label: 'Key Cert Sign' },
    { value: 'CRL_SIGN', label: 'CRL Sign' }
  ];

  readonly endEntityKeyUsages = [
    { value: 'DIGITAL_SIGNATURE', label: 'Digital Signature' },
    { value: 'KEY_ENCIPHERMENT', label: 'Key Encipherment' }
  ];

  get totalCerts(): number { return this.certificates.length; }
  get activeCerts(): number { return this.certificates.filter(c => !c.revoked).length; }
  get revokedCerts(): number { return this.certificates.filter(c => c.revoked).length; }
  get rootCerts(): number { return this.certificates.filter(c => c.certType === 'ROOT').length; }
  get caCertificates(): CertificateResponse[] {
    return this.certificates.filter(c => !c.revoked && (c.certType === 'ROOT' || c.certType === 'INTERMEDIATE'));
  }

  constructor(
    private authService: AuthService,
    private router: Router,
    private fb: FormBuilder,
    private certificateService: CertificateService,
    private adminService: AdminService,
    private templateService: CertificateTemplateService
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

    this.intermediateForm = this.fb.group({
      commonName: ['', Validators.required],
      organization: ['', Validators.required],
      organizationalUnit: [''],
      country: ['', [Validators.required, Validators.minLength(2), Validators.maxLength(2)]],
      validityYears: [3, [Validators.required, Validators.min(1)]],
      issuerSerialNumber: ['', Validators.required],
      templateId: [null],
      keyUsages: [[]],
      subjectKeyIdentifier: [false],
      authorityKeyIdentifier: [false],
      ownerEmail: ['']
    });

    this.endEntityForm = this.fb.group({
      commonName: ['', Validators.required],
      organization: ['', Validators.required],
      organizationalUnit: [''],
      country: ['', [Validators.required, Validators.minLength(2), Validators.maxLength(2)]],
      validityYears: [1, [Validators.required, Validators.min(1)]],
      issuerSerialNumber: ['', Validators.required],
      templateId: [null],
      keyUsages: [[]],
      subjectKeyIdentifier: [false],
      authorityKeyIdentifier: [false],
      ownerEmail: ['']
    });

    this.caUserForm = this.fb.group({
      firstName:    ['', Validators.required],
      lastName:     ['', Validators.required],
      email:        ['', [Validators.required, Validators.email]],
      organization: ['', Validators.required]
    });
  }

  ngOnInit(): void {
    this.userName = this.authService.getUserName();
    this.loadCertificates();
    this.loadTwoFactorStatus();
    this.loadTemplates();
  }

  // --- NOVO: učitavanje šablona ---
  loadTemplates(): void {
    this.templateService.getMyTemplates().subscribe({
      next: data => this.templates = data,
      error: () => {}
    });
  }

  // --- NOVO: primena šablona na intermediate formu ---
  onIntermediateTemplateChange(event: Event): void {
    const id = +(event.target as HTMLSelectElement).value;
    const template = this.templates.find(t => t.id === id);
    if (!template) {
      this.intermediateForm.patchValue({ templateId: null });
      return;
    }
    this.intermediateForm.patchValue({
      templateId: template.id,
      issuerSerialNumber: template.issuerSerialNumber,
      validityYears: template.maxValidityYears,
      keyUsages: [...(template.keyUsages ?? [])]
    });
  }

  // --- NOVO: primena šablona na end-entity formu ---
  onEndEntityTemplateChange(event: Event): void {
    const id = +(event.target as HTMLSelectElement).value;
    const template = this.templates.find(t => t.id === id);
    if (!template) {
      this.endEntityForm.patchValue({ templateId: null });
      return;
    }
    this.endEntityForm.patchValue({
      templateId: template.id,
      issuerSerialNumber: template.issuerSerialNumber,
      validityYears: template.maxValidityYears,
      keyUsages: [...(template.keyUsages ?? [])]
    });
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

  loadTwoFactorStatus(): void {
    this.authService.getTwoFactorStatus().subscribe({
      next: (status) => {
        this.twoFactorEnabled = status.enabled === true;
      },
      error: () => {
        this.twoFactorError = 'Greška pri učitavanju 2FA statusa.';
      }
    });
  }

  startTwoFactorSetup(): void {
    this.twoFactorLoading = true;
    this.twoFactorMessage = '';
    this.twoFactorError = '';
    this.twoFactorCode = '';

    this.authService.setupTwoFactor().subscribe({
      next: (setup) => {
        this.twoFactorLoading = false;
        this.twoFactorEnabled = setup.enabled === true;
        this.twoFactorSetup = setup.enabled ? null : setup;
        if (setup.enabled) {
          this.twoFactorMessage = '2FA je već uključen za ovaj nalog.';
        }
      },
      error: (err) => {
        this.twoFactorLoading = false;
        this.twoFactorError = err?.error?.error || 'Greška pri pokretanju 2FA podešavanja.';
      }
    });
  }

  enableTwoFactor(): void {
    if (!/^\d{6}$/.test(this.twoFactorCode)) {
      this.twoFactorError = 'Unesite 6-cifreni kod iz authenticator aplikacije.';
      return;
    }

    this.twoFactorLoading = true;
    this.twoFactorMessage = '';
    this.twoFactorError = '';

    this.authService.enableTwoFactor(this.twoFactorCode).subscribe({
      next: () => {
        this.twoFactorLoading = false;
        this.twoFactorEnabled = true;
        this.twoFactorSetup = null;
        this.twoFactorCode = '';
        this.twoFactorMessage = '2FA je uspešno uključen.';
      },
      error: (err) => {
        this.twoFactorLoading = false;
        this.twoFactorError = err?.error?.error || '2FA kod nije validan.';
      }
    });
  }

  disableTwoFactor(): void {
    if (!/^\d{6}$/.test(this.twoFactorDisableCode)) {
      this.twoFactorError = 'Unesite 6-cifreni kod za isključivanje 2FA.';
      return;
    }

    this.twoFactorLoading = true;
    this.twoFactorMessage = '';
    this.twoFactorError = '';

    this.authService.disableTwoFactor(this.twoFactorDisableCode).subscribe({
      next: () => {
        this.twoFactorLoading = false;
        this.twoFactorEnabled = false;
        this.twoFactorDisableCode = '';
        this.twoFactorMessage = '2FA je isključen.';
      },
      error: (err) => {
        this.twoFactorLoading = false;
        this.twoFactorError = err?.error?.error || '2FA kod nije validan.';
      }
    });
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

  createIntermediateCertificate(): void {
    if (this.intermediateForm.invalid || this.isSubmittingIntermediate) {
      this.intermediateForm.markAllAsTouched();
      return;
    }
    this.isSubmittingIntermediate = true;
    this.error = '';
    this.success = '';

    this.certificateService.createIntermediateCertificate(this.intermediateForm.value).subscribe({
      next: (cert) => {
        this.success = `Intermediate sertifikat "${cert.commonName}" je uspešno kreiran.`;
        this.intermediateForm.reset({
          validityYears: 3,
          keyUsages: [],
          subjectKeyIdentifier: false,
          authorityKeyIdentifier: false,
          ownerEmail: '',
          templateId: null
        });
        this.loadCertificates();
        this.isSubmittingIntermediate = false;
      },
      error: (err) => {
        this.error = err?.error?.error || 'Greška pri kreiranju intermediate sertifikata.';
        this.isSubmittingIntermediate = false;
      }
    });
  }

  createEndEntityCertificate(): void {
    if (this.endEntityForm.invalid || this.isSubmittingEndEntity) {
      this.endEntityForm.markAllAsTouched();
      return;
    }
    this.isSubmittingEndEntity = true;
    this.error = '';
    this.success = '';

    this.certificateService.createEndEntityCertificate(this.endEntityForm.value).subscribe({
      next: (cert) => {
        this.success = `End-entity sertifikat "${cert.commonName}" je uspešno kreiran.`;
        this.endEntityForm.reset({
          validityYears: 1,
          keyUsages: [],
          subjectKeyIdentifier: false,
          authorityKeyIdentifier: false,
          ownerEmail: '',
          templateId: null
        });
        this.loadCertificates();
        this.isSubmittingEndEntity = false;
      },
      error: (err) => {
        this.error = err?.error?.error || 'Greška pri kreiranju end-entity sertifikata.';
        this.isSubmittingEndEntity = false;
      }
    });
  }

  createCaUser(): void {
    if (this.caUserForm.invalid || this.isSubmittingCaUser) {
      this.caUserForm.markAllAsTouched();
      return;
    }
    this.isSubmittingCaUser = true;
    this.error = '';
    this.success = '';

    this.adminService.createCaUser(this.caUserForm.value).subscribe({
      next: () => {
        this.success = `CA korisnik "${this.caUserForm.value.email}" je uspešno kreiran. Lozinka je poslata na email.`;
        this.caUserForm.reset();
        this.isSubmittingCaUser = false;
      },
      error: (err) => {
        this.error = err?.error?.message || 'Greška pri kreiranju CA korisnika.';
        this.isSubmittingCaUser = false;
      }
    });
  }

  revokeCertificate(serialNumber: string): void {
    const reason = prompt(
      'Razlog povlačenja:\nKEY_COMPROMISE\nCA_COMPROMISE\nAFFILIATION_CHANGED\nSUPERSEDED\nCESSATION_OF_OPERATION\nUNSPECIFIED'
    );
    if (!reason) return;

    this.certificateService.revokeCertificate({ serialNumber, reason: reason as any }).subscribe({
      next: () => {
        this.success = 'Sertifikat je povučen.';
        this.loadCertificates();
      },
      error: (err) => {
        this.error = err?.error?.error || 'Greška pri povlačenju sertifikata.';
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
        this.syncSelectedCertificate();
        this.isLoadingCertificates = false;
      },
      error: () => {
        this.error = 'Nije moguće učitati sertifikate.';
        this.isLoadingCertificates = false;
      }
    });
  }

  certTypeLabel(type: string): string {
    const labels: Record<string, string> = {
      ROOT: 'Root CA',
      INTERMEDIATE: 'Intermediate',
      END_ENTITY: 'End-Entity'
    };
    return labels[type] ?? type;
  }

  formatDate(dateStr: string): string {
    return new Date(dateStr).toLocaleDateString('sr-RS', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric'
    });
  }

  formatDateTime(dateStr: string): string {
    return new Date(dateStr).toLocaleString('sr-RS', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  getIssuerName(issuerSerialNumber: string): string {
    const issuer = this.certificates.find(
      certificate => certificate.serialNumber === issuerSerialNumber
    );
    return issuer?.commonName ?? issuerSerialNumber;
  }

  selectCertificate(certificate: CertificateResponse): void {
    this.selectedCertificate = certificate;
    this.selectedCertificateDetails = null;
    this.certificateService.getCertificateBySerial(certificate.serialNumber).subscribe({
      next: (details) => {
        if (this.selectedCertificate?.serialNumber === details.serialNumber) {
          this.selectedCertificateDetails = details;
        }
      },
      error: () => {
        this.selectedCertificateDetails = certificate;
      }
    });
  }

  private syncSelectedCertificate(): void {
    if (this.certificates.length === 0) {
      this.selectedCertificate = null;
      this.selectedCertificateDetails = null;
      return;
    }

    if (!this.selectedCertificate) {
      this.selectCertificate(this.certificates[0]);
      return;
    }

    const updatedSelection = this.certificates.find(
      certificate => certificate.serialNumber === this.selectedCertificate?.serialNumber
    );

    this.selectCertificate(updatedSelection ?? this.certificates[0]);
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

  onIntermediateKeyUsageChange(keyUsage: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    const currentValues: string[] = this.intermediateForm.value.keyUsages ?? [];
    if (checked) {
      this.intermediateForm.patchValue({ keyUsages: [...new Set([...currentValues, keyUsage])] });
    } else {
      this.intermediateForm.patchValue({ keyUsages: currentValues.filter(v => v !== keyUsage) });
    }
  }

  onEndEntityKeyUsageChange(keyUsage: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    const currentValues: string[] = this.endEntityForm.value.keyUsages ?? [];
    if (checked) {
      this.endEntityForm.patchValue({ keyUsages: [...new Set([...currentValues, keyUsage])] });
    } else {
      this.endEntityForm.patchValue({ keyUsages: currentValues.filter(v => v !== keyUsage) });
    }
  }

  ownerLabel(certificate: CertificateResponse): string {
    const fullName = [certificate.ownerFirstName, certificate.ownerLastName].filter(Boolean).join(' ').trim();
    if (fullName && certificate.ownerEmail) {
      return `${fullName} · ${certificate.ownerEmail}`;
    }
    return fullName || certificate.ownerEmail || 'Nije dostupno';
  }

  keyUsageLabel(value: string): string {
    const labels: Record<string, string> = {
      DIGITAL_SIGNATURE: 'Digital Signature',
      KEY_ENCIPHERMENT: 'Key Encipherment',
      KEY_CERT_SIGN: 'Key Cert Sign',
      CRL_SIGN: 'CRL Sign'
    };
    return labels[value] ?? value;
  }

  ownerName(certificate: CertificateResponse): string {
    const fullName = [certificate.ownerFirstName, certificate.ownerLastName].filter(Boolean).join(' ').trim();
    return fullName || 'Nije dostupno';
  }

  formatKeyUsages(keyUsages?: string[]): string {
    return keyUsages?.length ? keyUsages.map(value => this.keyUsageLabel(value)).join(', ') : 'Nije definisano';
  }

  formatChainPath(chainPath?: string[]): string {
    return chainPath?.length ? chainPath.join(' -> ') : 'Nije dostupno';
  }
}