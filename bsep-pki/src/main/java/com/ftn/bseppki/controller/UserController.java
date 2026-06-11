package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.UserOptionDTO;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

    private final UserRepository userRepository;

    @GetMapping
    public List<UserOptionDTO> getUsers(Authentication authentication) {
        String currentEmail = authentication.getName();

        return userRepository.findAll().stream()
                .filter(user -> !user.getEmail().equals(currentEmail))
                .filter(user -> user.getRole() == User.Role.USER)
                .map(user -> new UserOptionDTO(
                        user.getId(),
                        user.getEmail(),
                        user.getFirstName(),
                        user.getLastName()
                ))
                .toList();
    }
}