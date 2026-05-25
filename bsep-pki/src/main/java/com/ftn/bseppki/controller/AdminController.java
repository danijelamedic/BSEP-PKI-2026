package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.CreateCaUserRequest;
import com.ftn.bseppki.service.AdminService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
public class AdminController {

    private final AdminService adminService;

    @PostMapping("/ca-users")
    public ResponseEntity<?> createCaUser(@Valid @RequestBody CreateCaUserRequest request) {
        adminService.createCaUser(request);
        return ResponseEntity.ok(Map.of("message", "CA korisnik uspešno kreiran"));
    }
}