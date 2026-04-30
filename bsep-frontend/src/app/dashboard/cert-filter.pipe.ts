import { Pipe, PipeTransform } from '@angular/core';
import { CertificateResponse } from './certificate.service';

@Pipe({ name: 'certFilter' })
export class CertFilterPipe implements PipeTransform {
  transform(certs: CertificateResponse[], type: string): CertificateResponse[] {
    if (!certs) return [];
    return certs.filter(c => c.certType === type);
  }
}