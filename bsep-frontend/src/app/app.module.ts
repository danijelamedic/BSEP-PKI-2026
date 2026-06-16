import { NgModule } from '@angular/core';
import { BrowserModule } from '@angular/platform-browser';
import { AdminDashboardComponent } from './admin/admin-dashboard.component';
import { AppRoutingModule } from './app-routing.module';
import { AppComponent } from './app.component';
import { LoginComponent } from './auth/login/login.component';
import { RegisterComponent } from './auth/register/register.component';
import { HttpClientModule } from '@angular/common/http';
import { ReactiveFormsModule, FormsModule } from '@angular/forms';
import { DashboardComponent } from './dashboard/dashboard.component';
import { HomeComponent } from './home/home.component';
import { CertFilterPipe } from './dashboard/cert-filter.pipe';
import { PasswordManagerComponent } from './password-manager/password-manager.component';
import { HTTP_INTERCEPTORS } from '@angular/common/http';
import { JwtInterceptor } from './auth/jwt.interceptor';
import { ChangePasswordComponent } from './change-password/change-password.component';
import { CsrComponent } from './csr/csr.component';
import { ForgotPasswordComponent } from './auth/forgot-password/forgot-password.component';
import { ResetPasswordComponent } from './auth/reset-password/reset-password.component';
import { CertificateTemplatesComponent } from './templates/certificate-templates.component';
import { ActiveSessionsComponent } from './dashboard/active-sessions.component';

@NgModule({
  declarations: [AppComponent, LoginComponent, RegisterComponent, DashboardComponent, AdminDashboardComponent, HomeComponent, CertFilterPipe, PasswordManagerComponent, CsrComponent, ChangePasswordComponent, ForgotPasswordComponent, ResetPasswordComponent, CertificateTemplatesComponent, ActiveSessionsComponent],
  imports: [BrowserModule, AppRoutingModule, HttpClientModule, ReactiveFormsModule, FormsModule],
  providers: [
    { provide: HTTP_INTERCEPTORS, useClass: JwtInterceptor, multi: true }
  ],
  bootstrap: [AppComponent]
})
export class AppModule {}
