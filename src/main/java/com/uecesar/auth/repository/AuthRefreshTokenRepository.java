package com.uecesar.auth.repository;

import com.uecesar.auth.model.AuthRefreshToken;
import com.uecesar.auth.model.AuthUser;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface AuthRefreshTokenRepository extends JpaRepository<AuthRefreshToken, Long> {

    Optional<AuthRefreshToken> findByToken(String token);

    Optional<AuthRefreshToken> findByUser_Id(Long userId);

    @Modifying
    int deleteByUser(AuthUser user);

    @Modifying
    int deleteByUser_Id(Long userId);
}
