package com.pranathi.login.repository;

import com.pranathi.login.model.AuthProvider;
import com.pranathi.login.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    Optional<User> findByUsername(String username);

    Optional<User> findByEmail(String email);

    Optional<User> findByProviderUserIdAndAuthProvider(String providerUserId, AuthProvider authProvider);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);
}