import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private api = `${environment.apiUrl}/api/auth`;

  constructor(private http: HttpClient) { }

  register(data: any): Observable<any> {
    return this.http.post(`${this.api}/register`, data);
  }

  login(data: any): Observable<any> {
    return this.http.post(`${this.api}/login`, data);
  }

  loginWithTwoFactor(twoFactorToken: string, code: string): Observable<any> {
    return this.http.post(`${this.api}/login/2fa`, { twoFactorToken, code });
  }

  forgotPassword(email: string): Observable<any> {
    return this.http.post(`${this.api}/forgot-password`, { email });
  }

  resetPassword(token: string, newPassword: string): Observable<any> {
    return this.http.post(`${this.api}/reset-password`, { token, newPassword });
  }

  saveToken(token: string): void {
    localStorage.setItem('token', token);
  }

  getToken(): string | null {
    return localStorage.getItem('token');
  }

  logout(): void {
    localStorage.removeItem('token');
  }

 isLoggedIn(): boolean {
  const payload = this.getPayload();
  if (!payload) return false;
  const now = Math.floor(Date.now() / 1000);
  return payload.exp ? payload.exp > now : false;
}

  private getPayload(): any | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      return JSON.parse(atob(token.split('.')[1]));
    } catch {
      return null;
    }
  }

  getUserRole(): 'ADMIN' | 'CA_USER' | 'END_USER' | 'USER' | null {
    const payload = this.getPayload();
    return payload?.role ?? null;
  }

  getUserName(): string {
    const payload = this.getPayload();
    if (!payload) return 'Korisnik';
    // Try common JWT name fields
    return payload.name ?? payload.firstName ?? payload.sub ?? 'Korisnik';
  }

  getOrganization(): string {
    const payload = this.getPayload();
    return payload?.organization ?? '';
  }

  isAdmin(): boolean {
    return this.getUserRole() === 'ADMIN';
  }

  isCAUser(): boolean {
    return this.getUserRole() === 'CA_USER';
  }

  isEndUser(): boolean {
    const role = this.getUserRole();
    return role === 'END_USER' || role === 'USER';
  }

  changePassword(newPassword: string): Observable<any> {
    return this.http.post(`${this.api}/change-password`, { newPassword });
  }

  getTwoFactorStatus(): Observable<any> {
    return this.http.get(`${environment.apiUrl}/api/2fa/status`);
  }

  setupTwoFactor(): Observable<any> {
    return this.http.post(`${environment.apiUrl}/api/2fa/setup`, {});
  }

  enableTwoFactor(code: string): Observable<any> {
    return this.http.post(`${environment.apiUrl}/api/2fa/enable`, { code });
  }

  disableTwoFactor(code: string): Observable<any> {
    return this.http.post(`${environment.apiUrl}/api/2fa/disable`, { code });
  }

  mustChangePassword(): boolean {
    const payload = this.getPayload();
    return payload?.mustChangePassword === true;
  }

  getUserId(): number | null {
    const payload = this.getPayload();
    return payload?.id ?? payload?.userId ?? null;
  }
}
