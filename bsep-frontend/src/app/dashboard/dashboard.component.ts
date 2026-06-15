import { Component, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import {
  CertificateService,
  CertificateResponse,
  CreateRootCertificateRequest,
  CreateIntermediateCertificateRequest,
  CreateEndEntityCertificateRequest
} from './certificate.service';

import { CertificateTemplateService } from '../templates/certificate-template.service';
import { CertificateTemplateResponse } from '../templates/certificate-template.model';

export type UserRole = 'ADMIN' | 'CA_USER' | 'END_USER';

@Component({
  selector: 'app-dashboard',
  templateUrl: './dashboard.component.html',
  styleUrls: ['./dashboard.component.scss']
})
export class DashboardComponent implements OnInit {
  activeSection: 'pregled' | 'sertifikati' | 'profil' = 'pregled';
  userRole: UserRole = 'END_USER';
  userName = 'Korisnik';
  userOrg = '';
  twoFactorEnabled = false;
  twoFactorLoading = false;
  twoFactorSetup: { qrCodeUri?: string; qrCodeImage?: string } | null = null;
  twoFactorCode = '';
  twoFactorDisableCode = '';
  twoFactorMessage = '';
  twoFactorError = '';

  certificates: CertificateResponse[] = [];
  issuerCertificates: CertificateResponse[] = [];
  certificateTemplates: CertificateTemplateResponse[] = [];
  selectedCertificate: CertificateResponse | null = null;
  selectedCertificateDetails: CertificateResponse | null = null;
  loadingCerts = false;
  certError = '';

  showCreateRootModal = false;
  creatingRoot = false;
  createRootError = '';
  createRootSuccess = false;

  rootForm: CreateRootCertificateRequest = {
    commonName: '',
    organization: '',
    organizationalUnit: '',
    country: '',
    validityYears: 10,
    keyUsages: [],
    subjectKeyIdentifier: false,
    authorityKeyIdentifier: false
  };

  intermediateForm: CreateIntermediateCertificateRequest = {
    commonName: '',
    organization: '',
    organizationalUnit: '',
    country: '',
    validityYears: 1,
    issuerSerialNumber: '',
    keyUsages: [],
    subjectKeyIdentifier: false,
    authorityKeyIdentifier: false
  };

  endEntityForm: CreateEndEntityCertificateRequest = {
    commonName: '',
    organization: '',
    organizationalUnit: '',
    country: '',
    validityYears: 1,
    issuerSerialNumber: '',
    keyUsages: [],
    subjectKeyIdentifier: false,
    authorityKeyIdentifier: false
  };

  creatingIntermediate = false;
  creatingEndEntity = false;
  caRequestError = '';
  caRequestSuccess = '';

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
  get expiringSoon(): number {
    const cutoff = new Date();
    cutoff.setDate(cutoff.getDate() + 30);
    return this.certificates.filter(c => {
      const exp = new Date(c.validTo);
      return !c.revoked && exp <= cutoff && exp >= new Date();
    }).length;
  }

  constructor(
    private authService: AuthService,
    private router: Router,
    private certService: CertificateService,
    private templateService: CertificateTemplateService
  ) {}

  ngOnInit(): void {
    const role = this.authService.getUserRole();

    if (role === 'ADMIN') {
      this.router.navigate(['/admin']);
      return;
    }

    if (role === 'CA_USER' || role === 'END_USER') {
      this.userRole = role;
    }

    this.userName = this.authService.getUserName();
    this.userOrg = this.authService.getOrganization();

    this.loadCertificates();
    this.loadIssuerCertificates();
    this.loadCertificateTemplates();
    this.loadTwoFactorStatus();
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

  loadCertificates(): void {
    this.loadingCerts = true;
    this.certError = '';
    this.certService.getMyCertificates().subscribe({
      next: (certs: CertificateResponse[]) => {
        this.certificates = [...certs].sort(
          (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
        );
        this.syncSelectedCertificate();
        this.loadingCerts = false;
      },
      error: () => {
        this.certError = 'Greška pri učitavanju sertifikata.';
        this.loadingCerts = false;
      }
    });
  }

  loadIssuerCertificates(): void {
    this.certService.getAvailableIssuers().subscribe({
      next: (certificates: CertificateResponse[]) => {
        this.issuerCertificates = certificates;
      },
      error: () => {
        this.issuerCertificates = [];
      }
    });
  }

  loadCertificateTemplates(): void {
    if (this.userRole !== 'CA_USER') {
      return;
    }

    this.templateService.getMyTemplates().subscribe({
      next: (templates) => {
        this.certificateTemplates = templates;
      },
      error: () => {
        this.certificateTemplates = [];
      }
    });
  }

  openCreateRootModal(): void {
    this.rootForm = {
      commonName: '',
      organization: '',
      organizationalUnit: '',
      country: '',
      validityYears: 10,
      keyUsages: [],
      subjectKeyIdentifier: false,
      authorityKeyIdentifier: false
    };
    this.createRootError = '';
    this.createRootSuccess = false;
    this.showCreateRootModal = true;
  }

  closeCreateRootModal(): void {
    this.showCreateRootModal = false;
  }

  submitCreateRoot(): void {
    if (!this.rootForm.commonName || !this.rootForm.organization || !this.rootForm.country) {
      this.createRootError = 'Popunite sva obavezna polja.';
      return;
    }
    this.creatingRoot = true;
    this.createRootError = '';
    this.certService.createRootCertificate(this.rootForm).subscribe({
      next: (cert: CertificateResponse) => {
        this.creatingRoot = false;
        this.createRootSuccess = true;
        this.certificates = [cert, ...this.certificates];
        this.syncSelectedCertificate();
        setTimeout(() => this.closeCreateRootModal(), 1800);
      },
      error: (err: any) => {
        this.creatingRoot = false;
        this.createRootError = err?.error?.message ?? 'Greška pri kreiranju sertifikata.';
      }
    });
  }

  createIntermediateCertificate(): void {
    if (!this.intermediateForm.commonName.trim() || !this.intermediateForm.organization.trim() || !this.intermediateForm.country.trim() || !this.intermediateForm.issuerSerialNumber.trim()) {
      this.caRequestError = 'Popunite sva obavezna polja za intermediate sertifikat.';
      return;
    }
    this.creatingIntermediate = true;
    this.caRequestError = '';
    this.caRequestSuccess = '';

    const payload = {
      ...this.intermediateForm,
      organizationalUnit: this.intermediateForm.organizationalUnit?.trim() ?? '',
      country: this.intermediateForm.country.trim().toUpperCase(),
      keyUsages: this.intermediateForm.keyUsages ?? []
    };

    this.certService.createIntermediateCertificate(payload).subscribe({
      next: (cert) => {
        this.creatingIntermediate = false;
        this.caRequestSuccess = `Intermediate sertifikat "${cert.commonName}" je uspešno kreiran.`;
        this.intermediateForm = {
          commonName: '',
          organization: '',
          organizationalUnit: '',
          country: '',
          validityYears: 1,
          issuerSerialNumber: '',
          templateId: undefined,
          keyUsages: [],
          subjectKeyIdentifier: false,
          authorityKeyIdentifier: false
        };
        this.loadCertificates();
        this.loadIssuerCertificates();
      },
      error: (err) => {
        this.creatingIntermediate = false;
        this.caRequestError = err?.error?.message || err?.error?.error || 'Greška pri kreiranju intermediate sertifikata.';
      }
    });
  }

  createEndEntityCertificate(): void {
    if (!this.endEntityForm.commonName.trim() || !this.endEntityForm.organization.trim() || !this.endEntityForm.country.trim() || !this.endEntityForm.issuerSerialNumber.trim()) {
      this.caRequestError = 'Popunite sva obavezna polja za end-entity sertifikat.';
      return;
    }
    this.creatingEndEntity = true;
    this.caRequestError = '';
    this.caRequestSuccess = '';

    const payload = {
      ...this.endEntityForm,
      organizationalUnit: this.endEntityForm.organizationalUnit?.trim() ?? '',
      country: this.endEntityForm.country.trim().toUpperCase(),
      keyUsages: this.endEntityForm.keyUsages ?? []
    };

    this.certService.createEndEntityCertificate(payload).subscribe({
      next: (cert) => {
        this.creatingEndEntity = false;
        this.caRequestSuccess = `End-entity sertifikat "${cert.commonName}" je uspešno kreiran.`;
        this.endEntityForm = {
          commonName: '',
          organization: '',
          organizationalUnit: '',
          country: '',
          validityYears: 1,
          issuerSerialNumber: '',
          templateId: undefined,
          keyUsages: [],
          subjectKeyIdentifier: false,
          authorityKeyIdentifier: false
        };
        this.loadCertificates();
        this.loadIssuerCertificates();
      },
      error: (err) => {
        this.creatingEndEntity = false;
        this.caRequestError = err?.error?.message || err?.error?.error || 'Greška pri kreiranju end-entity sertifikata.';
      }
    });
  }

  toggleCaKeyUsage(formName: 'intermediate' | 'endEntity', keyUsage: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    const form = formName === 'intermediate' ? this.intermediateForm : this.endEntityForm;
    const currentValues: string[] = form.keyUsages ?? [];

    form.keyUsages = checked
      ? [...new Set([...currentValues, keyUsage])]
      : currentValues.filter(value => value !== keyUsage);
  }

  isCaKeyUsageSelected(formName: 'intermediate' | 'endEntity', keyUsage: string): boolean {
    const currentValues: string[] = (formName === 'intermediate' ? this.intermediateForm : this.endEntityForm).keyUsages ?? [];
    return currentValues.includes(keyUsage);
  }

  applyTemplate(formName: 'intermediate' | 'endEntity', templateId: number | string): void {
    const id = Number(templateId);

    if (!id) {
      if (formName === 'intermediate') {
        this.intermediateForm.templateId = undefined;
      } else {
        this.endEntityForm.templateId = undefined;
      }
      return;
    }

    const template = this.certificateTemplates.find(t => t.id === id);
    if (!template) {
      return;
    }

    const form = formName === 'intermediate' ? this.intermediateForm : this.endEntityForm;

    form.templateId = template.id;
    form.issuerSerialNumber = template.issuerSerialNumber;
    form.validityYears = template.maxValidityYears;
    form.keyUsages = [...template.keyUsages];
  }

  downloadCertificate(serial: string, commonName: string): void {
    this.certService.downloadCertificate(serial).subscribe({
      next: (blob) => {
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${commonName}.crt`;
        a.click();
        window.URL.revokeObjectURL(url);
      },
      error: () => {
        this.certError = 'Greška pri preuzimanju sertifikata.';
      }
    });
  }

  revokeCertificate(): void {}

  logout(): void {
    this.authService.logout();
    this.router.navigate(['/login']);
  }

  goHome(): void {
    this.router.navigate(['/']);
  }

  openPasswordManager(): void {
    this.router.navigate(['/password-manager']);
  }

  setSection(s: typeof this.activeSection): void {
    this.activeSection = s;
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
    const issuer = [...this.certificates, ...this.issuerCertificates].find(
      certificate => certificate.serialNumber === issuerSerialNumber
    );
    return issuer?.commonName ?? issuerSerialNumber;
  }

  selectCertificate(certificate: CertificateResponse): void {
    this.selectedCertificate = certificate;
    this.selectedCertificateDetails = null;
    this.certService.getCertificateBySerial(certificate.serialNumber).subscribe({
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

  issuerExists(serialNumber: string | undefined): boolean {
    if (!serialNumber) {
      return false;
    }

    return this.issuerCertificates.some(c => c.serialNumber === serialNumber);
  }
}
