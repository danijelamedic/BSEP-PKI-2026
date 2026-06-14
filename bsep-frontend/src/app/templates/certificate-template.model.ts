export interface CertificateTemplateResponse {
  id: number;
  name: string;
  issuerSerialNumber: string;
  cnRegex: string;
  sanRegex: string;
  maxValidityYears: number;
  keyUsages: string[];
  extendedKeyUsages: string[];
  createdAt: string;
}

export interface CreateCertificateTemplateRequest {
  name: string;
  issuerSerialNumber: string;
  cnRegex: string;
  sanRegex: string;
  maxValidityYears: number;
  keyUsages: string[];
  extendedKeyUsages: string[];
}