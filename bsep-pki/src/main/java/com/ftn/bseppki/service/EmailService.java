package com.ftn.bseppki.service;

import lombok.RequiredArgsConstructor;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class EmailService {

    private final JavaMailSender mailSender;

    public void sendActivationEmail(String toEmail, String token) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setTo(toEmail);
        message.setSubject("Aktivacija naloga");
        message.setText("Kliknite na link da aktivirate nalog:\n\n" +
                "http://localhost:8080/api/auth/activate?token=" + token);
        mailSender.send(message);
    }
}