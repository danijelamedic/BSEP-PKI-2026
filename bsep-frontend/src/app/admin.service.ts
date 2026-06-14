import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../environments/environment';

export interface CreateCaUserRequest {
  firstName: string;
  lastName: string;
  email: string;
  organization: string;
}

@Injectable({ providedIn: 'root' })
export class AdminService {
  private api = `${environment.apiUrl}/api/admin`;

  constructor(private http: HttpClient) {}

  createCaUser(data: CreateCaUserRequest): Observable<any> {
    return this.http.post(`${this.api}/ca-users`, data);
  }
}
