import { Component, OnInit } from '@angular/core';
import { AbstractControl, FormBuilder, FormGroup, ValidationErrors, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { AuthService } from '../auth.service';

function passwordStrengthValidator(control: AbstractControl): ValidationErrors | null {
  const value: string = control.value ?? '';
  if (!value) return null;
  const hasUpper = /[A-Z]/.test(value);
  const hasLower = /[a-z]/.test(value);
  const hasDigit = /[0-9]/.test(value);
  const hasSpecial = /[@$!%*?&]/.test(value);
  if (!hasUpper || !hasLower || !hasDigit || !hasSpecial) {
    return { weakPassword: true };
  }
  return null;
}

@Component({
  selector: 'app-reset-password',
  templateUrl: './reset-password.component.html',
  styleUrls: ['./reset-password.component.scss']
})
export class ResetPasswordComponent implements OnInit {
  form: FormGroup;
  token = '';
  error = '';
  success = '';
  isSubmitting = false;
  showPassword = false;

  constructor(
    private fb: FormBuilder,
    private route: ActivatedRoute,
    private router: Router,
    private authService: AuthService
  ) {
    this.form = this.fb.group({
      newPassword: ['', [Validators.required, Validators.minLength(8), passwordStrengthValidator]],
      confirmPassword: ['', Validators.required]
    }, { validators: this.passwordsMatch });
  }

  ngOnInit(): void {
    this.token = this.route.snapshot.queryParamMap.get('token') ?? '';
    if (!this.token) {
      this.error = 'Link za oporavak lozinke nije validan.';
      this.form.disable();
    }
  }

  private passwordsMatch(group: AbstractControl): ValidationErrors | null {
    const pw = group.get('newPassword')?.value;
    const confirm = group.get('confirmPassword')?.value;
    return pw === confirm ? null : { mismatch: true };
  }

  getStrength(): { score: number; label: string; color: string } {
    const value: string = this.form.get('newPassword')?.value ?? '';
    let score = 0;
    if (value.length >= 8) score++;
    if (value.length >= 12) score++;
    if (/[A-Z]/.test(value)) score++;
    if (/[0-9]/.test(value)) score++;
    if (/[@$!%*?&]/.test(value)) score++;
    if (score <= 1) return { score, label: 'Slaba', color: '#ef4444' };
    if (score <= 3) return { score, label: 'Srednja', color: '#f59e0b' };
    return { score, label: 'Jaka', color: '#22c55e' };
  }

  submit(): void {
    if (this.form.invalid || this.isSubmitting || !this.token) {
      this.form.markAllAsTouched();
      return;
    }

    this.isSubmitting = true;
    this.error = '';
    this.success = '';

    this.authService.resetPassword(this.token, this.form.value.newPassword).subscribe({
      next: () => {
        this.success = 'Lozinka je uspešno promenjena. MoŽete se prijaviti novom lozinkom.';
        this.isSubmitting = false;
        setTimeout(() => this.router.navigate(['/login']), 1800);
      },
      error: (err) => {
        this.error = err?.error?.error || err?.error?.message || 'Link nije validan ili je istekao.';
        this.isSubmitting = false;
      }
    });
  }
}
