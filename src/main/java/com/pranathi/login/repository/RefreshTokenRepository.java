package com.pranathi.login.repository;

import com.pranathi.login.model.RefreshToken;
import com.pranathi.login.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByToken(String token);

    List<RefreshToken> findByUser(User user);

    void deleteByUser(User user);

    void deleteByExpiresAtLessThan(Long timestamp);

    long countByUserAndRevokedFalse(User user);
}