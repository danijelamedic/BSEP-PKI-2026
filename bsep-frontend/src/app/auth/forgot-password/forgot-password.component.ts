import { Component } from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { AuthService } from '../auth.service';

@Component({
  selector: 'app-forgot-password',
  templateUrl: './forgot-password.component.html',
  styleUrls: ['./forgot-password.component.scss']
})
export class ForgotPasswordComponent {
  form: FormGroup;
  error = '';
  success = '';
  isSubmitting = false;

  constructor(private fb: FormBuilder, private authService: AuthService) {
    this.form = this.fb.group({
      email: ['', [Validators.required, Validators.email]]
    });
  }

  submit(): void {
    if (this.form.invalid || this.isSubmitting) {
      this.form.markAllAsTouched();
      return;
    }

    this.isSubmitting = true;
    this.error = '';
    this.success = '';

    this.authService.forgotPassword(this.form.value.email).subscribe({
      next: (response) => {
        this.success = response?.message || 'Link za oporavak lozinke je poslat.';
        this.isSubmitting = false;
      },
      error: (err) => {
        this.error = err?.error?.error || err?.error?.message || 'Zahtev trenutno nije moguće poslati. Pokušajte ponovo.';
        this.isSubmitting = false;
      }
    });
  }
}
