import { Component, OnInit } from '@angular/core';
import { CertificateService, CertificateResponse } from '../dashboard/certificate.service';
import { CertificateTemplateService } from './certificate-template.service';
import {
  CertificateTemplateResponse,
  CreateCertificateTemplateRequest
} from './certificate-template.model';

@Component({
  selector: 'app-certificate-templates',
  templateUrl: './certificate-templates.component.html',
  styleUrls: ['./certificate-templates.component.scss']
})
export class CertificateTemplatesComponent implements OnInit {

  templates: CertificateTemplateResponse[] = [];
  issuers: CertificateResponse[] = [];

  keyUsageOptions = [
    'DIGITAL_SIGNATURE',
    'KEY_ENCIPHERMENT',
    'KEY_CERT_SIGN',
    'CRL_SIGN'
  ];

  extendedKeyUsageOptions = [
    'SERVER_AUTH',
    'CLIENT_AUTH',
    'EMAIL_PROTECTION',
    'CODE_SIGNING'
  ];

  form: CreateCertificateTemplateRequest = {
    name: '',
    issuerSerialNumber: '',
    cnRegex: '',
    sanRegex: '',
    maxValidityYears: 1,
    keyUsages: [],
    extendedKeyUsages: []
  };

  successMessage = '';
  errorMessage = '';

  constructor(
    private templateService: CertificateTemplateService,
    private certificateService: CertificateService
  ) {}

  ngOnInit(): void {
    this.loadTemplates();
    this.loadIssuers();
  }

  loadTemplates(): void {
    this.templateService.getMyTemplates().subscribe({
      next: data => this.templates = data,
      error: () => this.errorMessage = 'Greška pri učitavanju šablona.'
    });
  }

  loadIssuers(): void {
    this.certificateService.getAvailableIssuers().subscribe({
      next: data => this.issuers = data,
      error: () => this.errorMessage = 'Greška pri učitavanju issuer sertifikata.'
    });
  }

  toggleKeyUsage(value: string): void {
    this.toggleValue(this.form.keyUsages, value);
  }

  toggleExtendedKeyUsage(value: string): void {
    this.toggleValue(this.form.extendedKeyUsages, value);
  }

  private toggleValue(list: string[], value: string): void {
    const index = list.indexOf(value);
    if (index >= 0) {
      list.splice(index, 1);
    } else {
      list.push(value);
    }
  }

  createTemplate(): void {
    this.successMessage = '';
    this.errorMessage = '';

    this.templateService.create(this.form).subscribe({
      next: () => {
        this.successMessage = 'Šablon je uspešno kreiran.';
        this.resetForm();
        this.loadTemplates();
      },
      error: err => {
        this.errorMessage = err.error?.error || 'Greška pri kreiranju šablona.';
      }
    });
  }

  resetForm(): void {
    this.form = {
      name: '',
      issuerSerialNumber: '',
      cnRegex: '',
      sanRegex: '',
      maxValidityYears: 1,
      keyUsages: [],
      extendedKeyUsages: []
    };
  }
}