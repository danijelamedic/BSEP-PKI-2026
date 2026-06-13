package com.ftn.bseppki.service;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class EmailService {

    private final JavaMailSender mailSender;

    @Value("${app.frontend-url:http://localhost:4200}")
    private String frontendUrl;

    public void sendActivationEmail(String toEmail, String token) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setTo(toEmail);
        message.setSubject("Aktivacija naloga");
        message.setText("Kliknite na link da aktivirate nalog:\n\n" +
                "http://localhost:8080/api/auth/activate?token=" + token);
        mailSender.send(message);
    }

    public void sendCaUserWelcomeEmail(String toEmail, String rawPassword) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setTo(toEmail);
        message.setSubject("PKI sistem — vaši pristupni podaci");
        message.setText(
                "Kreiran vam je CA korisnički nalog.\n\n" +
                        "Email: " + toEmail + "\n" +
                        "Lozinka: " + rawPassword + "\n\n" +
                        "Pri prvom loginu obavezno promenite lozinku."
        );
        mailSender.send(message);
    }

    public void sendPasswordResetEmail(String toEmail, String token) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setTo(toEmail);
        message.setSubject("Oporavak lozinke");
        message.setText(
                "Primili smo zahtev za oporavak lozinke.\n\n" +
                        "Kliknite na link da postavite novu lozinku:\n\n" +
                        frontendUrl + "/reset-password?token=" + token + "\n\n" +
                        "Link je jednokratan i važi 30 minuta. " +
                        "Ako niste vi tražili oporavak lozinke, ignorišite ovu poruku."
        );
        mailSender.send(message);
    }
}