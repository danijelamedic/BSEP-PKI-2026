import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

export interface CreateCaUserRequest {
  firstName: string;
  lastName: string;
  email: string;
  organization: string;
}

@Injectable({ providedIn: 'root' })
export class AdminService {
  private api = 'http://localhost:8080/api/admin';

  constructor(private http: HttpClient) {}

  createCaUser(data: CreateCaUserRequest): Observable<any> {
    return this.http.post(`${this.api}/ca-users`, data);
  }
}