import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { environment } from '../../environments/environment';

export interface CertificateResponse {
  id: number;
  serialNumber: string;
  commonName: string;
  organization: string;
  issuerSerialNumber: string;
  certType: 'ROOT' | 'INTERMEDIATE' | 'END_ENTITY';
  validFrom: string;
  validTo: string;
  revoked: boolean;
  keystoreAlias: string;
  createdAt: string;
  organizationalUnit?: string | null;
  country?: string | null;
  issuerCommonName?: string | null;
  ownerEmail?: string | null;
  ownerFirstName?: string | null;
  ownerLastName?: string | null;
  ownerOrganization?: string | null;
  keyUsages?: string[];
  subjectKeyIdentifier?: boolean;
  authorityKeyIdentifier?: boolean;
  privateKeyStored?: boolean;
  chainPath?: string[];
}

export interface CreateRootCertificateRequest {
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  validityYears: number;
  keyUsages: string[];
  subjectKeyIdentifier: boolean;
  authorityKeyIdentifier: boolean;
}

export interface RevokeCertificateRequest {
  serialNumber: string;
  reason: RevocationReason;
}

export type RevocationReason =
  | 'KEY_COMPROMISE'
  | 'CA_COMPROMISE'
  | 'AFFILIATION_CHANGED'
  | 'SUPERSEDED'
  | 'CESSATION_OF_OPERATION'
  | 'CERTIFICATE_HOLD'
  | 'PRIVILEGE_WITHDRAWN'
  | 'UNSPECIFIED';

export interface CreateIntermediateCertificateRequest {
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  validityYears: number;
  issuerSerialNumber: string;
  templateId?: number;
  keyUsages: string[];
  san?: string;                   
  extendedKeyUsages?: string[];    
  subjectKeyIdentifier: boolean;
  authorityKeyIdentifier: boolean;
  ownerEmail?: string;
}

export interface CreateEndEntityCertificateRequest {
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  validityYears: number;
  issuerSerialNumber: string;
  templateId?: number;
  keyUsages: string[];
  san?: string;                   
  extendedKeyUsages?: string[];    
  subjectKeyIdentifier: boolean;
  authorityKeyIdentifier: boolean;
  ownerEmail?: string;
}

@Injectable({ providedIn: 'root' })
export class CertificateService {
  private api = `${environment.apiUrl}/api/certificates`;

  constructor(private http: HttpClient, private authService: AuthService) {}

  createRootCertificate(data: CreateRootCertificateRequest): Observable<CertificateResponse> {
    return this.http.post<CertificateResponse>(`${this.api}/root`, data, {
      headers: this.buildAuthHeaders()
    });
  }

  getAllCertificates(): Observable<CertificateResponse[]> {
    return this.http.get<CertificateResponse[]>(this.api, {
      headers: this.buildAuthHeaders()
    });
  }

  getCertificateBySerial(serial: string): Observable<CertificateResponse> {
    return this.http.get<CertificateResponse>(`${this.api}/${serial}`, {
      headers: this.buildAuthHeaders()
    });
  }

  revokeCertificate(data: RevokeCertificateRequest): Observable<void> {
    return this.http.post<void>(`${this.api}/revoke`, data, {
      headers: this.buildAuthHeaders()
    });
  }

  downloadCertificate(serial: string): Observable<Blob> {
    return this.http.get(`${this.api}/${serial}/download`, {
      headers: this.buildAuthHeaders(),
      responseType: 'blob'
    });
  }

  private buildAuthHeaders(): HttpHeaders {
    const token = this.authService.getToken();
    return new HttpHeaders({
      Authorization: `Bearer ${token ?? ''}`
    });
  }

  getMyCertificates(): Observable<CertificateResponse[]> {
    return this.http.get<CertificateResponse[]>(`${this.api}/my`, {
      headers: this.buildAuthHeaders()
    });
  }

  createIntermediateCertificate(data: CreateIntermediateCertificateRequest): Observable<CertificateResponse> {
    return this.http.post<CertificateResponse>(`${this.api}/intermediate`, data, {
      headers: this.buildAuthHeaders()
    });
  }

  createEndEntityCertificate(data: CreateEndEntityCertificateRequest): Observable<CertificateResponse> {
    return this.http.post<CertificateResponse>(`${this.api}/end-entity`, data, {
      headers: this.buildAuthHeaders()
    });
  }

  getAvailableIssuers(): Observable<CertificateResponse[]> {
    return this.http.get<CertificateResponse[]>(`${this.api}/issuers`, {
      headers: this.buildAuthHeaders()
    });
  }
}