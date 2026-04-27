import { Component } from '@angular/core';
import { FormBuilder, FormGroup, Validators, AbstractControl } from '@angular/forms';
import { Router } from '@angular/router';
import { AuthService } from '../auth.service';
import * as zxcvbn from 'zxcvbn';

@Component({
  selector: 'app-register',
  templateUrl: './register.component.html',
  styleUrls: ['./register.component.scss']
})
export class RegisterComponent {
  form: FormGroup;
  error = '';
  success = '';
  passwordStrength = 0;
  strengthLabels = ['Veoma slaba', 'Slaba', 'Srednja', 'Jaka', 'Veoma jaka'];

  constructor(private fb: FormBuilder, private authService: AuthService, private router: Router) {
    this.form = this.fb.group({
      firstName: ['', Validators.required],
      lastName: ['', Validators.required],
      email: ['', [Validators.required, Validators.email]],
      password: ['', [Validators.required,
        Validators.pattern('^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[@$!%*?&])[A-Za-z\\d@$!%*?&]{8,}$')]],
      confirmPassword: ['', Validators.required],
      organization: ['']
    }, { validators: this.passwordMatch });
  }

  passwordMatch(group: AbstractControl) {
    const pass = group.get('password')?.value;
    const confirm = group.get('confirmPassword')?.value;
    return pass === confirm ? null : { mismatch: true };
  }

  onPasswordInput() {
    const val = this.form.get('password')?.value || '';
this.passwordStrength = (zxcvbn as any).default(val).score;
  }

  getStrengthColor(): string {
    const colors = ['#ff4444', '#ff8800', '#ffcc00', '#88cc00', '#00cc44'];
    return colors[this.passwordStrength];
  }

  submit() {
    if (this.form.invalid) return;
    const { confirmPassword, ...data } = this.form.value;
    this.authService.register(data).subscribe({
      next: () => {
        this.success = 'Registracija uspešna! Proverite email za aktivaciju.';
        this.error = '';
      },
      error: (err) => {
        this.error = err.error?.message || 'Greška pri registraciji';
        this.success = '';
      }
    });
  }
}