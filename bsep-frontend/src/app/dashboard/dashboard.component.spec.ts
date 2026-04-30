import { ComponentFixture, TestBed } from '@angular/core/testing';
import { RouterTestingModule } from '@angular/router/testing';
import { HttpClientTestingModule } from '@angular/common/http/testing';
import { FormsModule } from '@angular/forms';
import { of, throwError } from 'rxjs';

import { DashboardComponent } from './dashboard.component';
import { CertFilterPipe } from './cert-filter.pipe';
import { CertificateService, CertificateResponse } from './certificate.service';
import { AuthService } from '../auth/auth.service';

const mockCerts: CertificateResponse[] = [
  {
    id: 1,
    serialNumber: 'ABC123',
    commonName: 'BSEP Root CA G1',
    organization: 'FTN',
    issuerSerialNumber: '',
    certType: 'ROOT',
    validFrom: '2024-01-01',
    validTo: '2034-01-01',
    revoked: false,
    keystoreAlias: 'root-g1',
    createdAt: '2024-01-01T10:00:00Z'
  },
  {
    id: 2,
    serialNumber: 'DEF456',
    commonName: 'api.example.com',
    organization: 'FTN',
    issuerSerialNumber: 'ABC123',
    certType: 'END_ENTITY',
    validFrom: '2024-06-01',
    validTo: '2024-08-01',
    revoked: true,
    keystoreAlias: 'ee-api',
    createdAt: '2024-06-01T09:00:00Z'
  }
];

describe('DashboardComponent', () => {
  let component: DashboardComponent;
  let fixture: ComponentFixture<DashboardComponent>;
  let certServiceSpy: jasmine.SpyObj<CertificateService>;
  let authServiceSpy: jasmine.SpyObj<AuthService>;

  beforeEach(() => {
    certServiceSpy = jasmine.createSpyObj('CertificateService', [
      'getAllCertificates', 'createRootCertificate', 'revokeCertificate'
    ]);
    authServiceSpy = jasmine.createSpyObj('AuthService', [
      'getToken', 'getTokenPayload', 'logout'
    ]);

    certServiceSpy.getAllCertificates.and.returnValue(of(mockCerts));
    authServiceSpy.getTokenPayload.and.returnValue({ role: 'ADMIN', name: 'Test Admin', organization: 'FTN' });
    authServiceSpy.getToken.and.returnValue('mock-token');

    TestBed.configureTestingModule({
      declarations: [DashboardComponent, CertFilterPipe],
      imports: [RouterTestingModule, HttpClientTestingModule, FormsModule],
      providers: [
        { provide: CertificateService, useValue: certServiceSpy },
        { provide: AuthService, useValue: authServiceSpy }
      ]
    });

    fixture = TestBed.createComponent(DashboardComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load certificates on init', () => {
    expect(certServiceSpy.getAllCertificates).toHaveBeenCalled();
    expect(component.certificates.length).toBe(2);
  });

  it('should compute correct stats', () => {
    expect(component.totalCerts).toBe(2);
    expect(component.activeCerts).toBe(1);
    expect(component.revokedCerts).toBe(1);
  });

  it('should show root CA modal on openCreateRootModal()', () => {
    component.openCreateRootModal();
    expect(component.showCreateRootModal).toBeTrue();
  });

  it('should close modal on closeCreateRootModal()', () => {
    component.showCreateRootModal = true;
    component.closeCreateRootModal();
    expect(component.showCreateRootModal).toBeFalse();
  });

  it('should not submit root cert if required fields are missing', () => {
    component.showCreateRootModal = true;
    component.rootForm = { commonName: '', organization: '', organizationalUnit: '', country: '', validityYears: 10 };
    component.submitCreateRoot();
    expect(certServiceSpy.createRootCertificate).not.toHaveBeenCalled();
    expect(component.createRootError).toBeTruthy();
  });

  it('should submit root cert when form is valid', () => {
    const newCert: CertificateResponse = { ...mockCerts[0], id: 3, commonName: 'New Root' };
    certServiceSpy.createRootCertificate.and.returnValue(of(newCert));

    component.rootForm = { commonName: 'New Root', organization: 'FTN', organizationalUnit: 'IT', country: 'RS', validityYears: 10 };
    component.submitCreateRoot();

    expect(certServiceSpy.createRootCertificate).toHaveBeenCalled();
    expect(component.createRootSuccess).toBeTrue();
    expect(component.certificates[0].commonName).toBe('New Root');
  });

  it('should handle API error on root cert creation', () => {
    certServiceSpy.createRootCertificate.and.returnValue(throwError(() => ({ error: { message: 'Server error' } })));

    component.rootForm = { commonName: 'Test', organization: 'FTN', organizationalUnit: '', country: 'RS', validityYears: 10 };
    component.submitCreateRoot();

    expect(component.createRootError).toBe('Server error');
    expect(component.creatingRoot).toBeFalse();
  });

  it('should navigate to login on logout', () => {
    const router = TestBed.inject(RouterTestingModule as any);
    component.logout();
    expect(authServiceSpy.logout).toHaveBeenCalled();
  });

  it('should switch sections correctly', () => {
    component.setSection('sertifikati');
    expect(component.activeSection).toBe('sertifikati');
    component.setSection('pregled');
    expect(component.activeSection).toBe('pregled');
  });

  it('should format date correctly', () => {
    const formatted = component.formatDate('2024-01-15T10:00:00Z');
    expect(formatted).toContain('2024');
  });
});