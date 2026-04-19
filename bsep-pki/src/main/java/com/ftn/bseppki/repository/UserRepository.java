package com.ftn.bseppki.repository;

import com.ftn.bseppki.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRepository extends JpaRepository<User, Long> {
}