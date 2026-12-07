package com.veeteq.auth.authservice.service;

import com.veeteq.auth.authservice.entity.AuthUser;
import com.veeteq.auth.authservice.entity.UserRole;
import com.veeteq.auth.authservice.exception.UserNotFoundException;
import com.veeteq.auth.authservice.repository.AuthUserRepository;
import com.veeteq.auth.authservice.security.SecurityAuditLogger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
public class AdminServiceTest {

    @Mock
    private AuthUserRepository repository;

    @Mock
    private SecurityAuditLogger auditLogger;

    @InjectMocks
    private AdminService service;

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("Should find user by ID")
    void shouldFindUser() {
        var user = new AuthUser();
        user.setId(1L);

        when(repository.findById(1L)).thenReturn(Optional.of(user));

        var result = service.findById(1L);
        assertEquals(1L, result.getId());
    }

    @Test
    @DisplayName("Should throw UserNotFoundException when user does not exist")
    void shouldThrowUserNotFound() {
        when(repository.findById(999L)).thenReturn(Optional.empty());

        assertThrows(UserNotFoundException.class, () -> service.findById(999L));
        verifyNoInteractions(auditLogger);
    }

    @Test
    @DisplayName("Should update user profile details")
    void shouldUpdateUser() {
        var user = new AuthUser()
                .setId(1L)
                .setUsername("john");

        when(repository.findById(1L)).thenReturn(Optional.of(user));
        when(repository.save(any(AuthUser.class))).thenAnswer(i -> i.getArgument(0));

        var result = service.update(
                1L,
                "john@example.com",
                "John",
                "McLane",
                true);

        assertEquals("john@example.com", result.getEmail());
        assertEquals("John", result.getFirstname());

        verify(repository).save(any(AuthUser.class));
    }

    @Test
    @DisplayName("Should throw IllegalArgumentException when empty role set is provided")
    void shouldRejectEmptyRoleSet() {
        assertThrows(IllegalArgumentException.class, () -> service.updateRoles(1L, Set.of()));
        verifyNoInteractions(auditLogger);
    }

    @Test
    @DisplayName("Should prevent admin from removing ACCOUNT_ADMIN role from their own account")
    void shouldPreventRemovingOwnAdminRole() {
        var user = new AuthUser()
                .setId(1L)
                .setUsername("jmclane")
                .addToRoles(UserRole.ACCOUNT_ADMIN);

        when(repository.findById(1L)).thenReturn(Optional.of(user));

        var authentication = new UsernamePasswordAuthenticationToken("jmclane", null, List.of());
        SecurityContextHolder.getContext().setAuthentication(authentication);

        assertThrows(IllegalArgumentException.class, () -> service.updateRoles(1L, Set.of(UserRole.USER_ROLE)));
        verifyNoInteractions(auditLogger);
    }

    @Test
    @DisplayName("Should allow updating another user's roles and trigger security audit log")
    void shouldAllowEditingAnotherUsersRoles() {
        var user = new AuthUser()
                .setId(2L)
                .setUsername("john")
                .addToRoles(UserRole.ACCOUNT_ADMIN);

        when(repository.findById(2L)).thenReturn(Optional.of(user));
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("admin", null));

        Set<UserRole> newRoles = Set.of(UserRole.DOCUMENT_ADMIN);
        var result = service.updateRoles(2L, newRoles);

        assertTrue(result.getRoles().contains(UserRole.DOCUMENT_ADMIN));
        verify(repository).save(user);
        verify(auditLogger).logRoleChange(2L, "john", newRoles);
    }

    // --- User Status & Audit Logging Tests ---
    @Test
    @DisplayName("Should enable user account and trigger security audit log")
    void shouldEnableUserAndLogAuditEvent() {
        var user = new AuthUser()
                .setId(1L)
                .setUsername("john_doe")
                .setEnabled(false);
        user.setEnabled(false);

        when(repository.findById(1L)).thenReturn(Optional.of(user));
        when(repository.save(any(AuthUser.class))).thenAnswer(invocation -> invocation.getArgument(0));

        AuthUser result = service.enable(1L);

        assertTrue(result.isEnabled());
        verify(repository).save(user);
        verify(auditLogger).logUserStatusChange(1L, "john_doe", true);
    }

    @Test
    @DisplayName("Should update user roles and trigger security audit log")
    void shouldUpdateRolesAndLogAuditEvent() {
        var user = new AuthUser()
                .setId(1L)
                .setUsername("john")
                .setEnabled(false);

        when(repository.findById(1L)).thenReturn(Optional.of(user));
        when(repository.save(any(AuthUser.class))).thenAnswer(invocation -> invocation.getArgument(0));

        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("admin", null));

        Set<UserRole> newRoles = Set.of(UserRole.USER_ROLE, UserRole.DOCUMENT_ADMIN);
        AuthUser result = service.updateRoles(1L, newRoles);

        assertNotNull(result);
        assertTrue(result.getRoles().contains(UserRole.DOCUMENT_ADMIN));
        verify(repository).save(user);
        verify(auditLogger).logRoleChange(1L, "john", newRoles);
    }

    @Test
    @DisplayName("Should disable user account and trigger security audit log")
    void shouldDisableUserAndLogAuditEvent() {
        var user = new AuthUser()
                .setId(1L)
                .setUsername("john_doe")
                .setEnabled(false);

        when(repository.findById(1L)).thenReturn(Optional.of(user));
        when(repository.save(any(AuthUser.class))).thenAnswer(invocation -> invocation.getArgument(0));

        var result = service.disable(1L);

        assertFalse(result.isEnabled());
        verify(repository).save(user);
        verify(auditLogger).logUserStatusChange(1L, "john_doe", false);
    }

    @Test
    @DisplayName("Should delete user by ID and trigger security audit log")
    void shouldDeleteUserAndLogAuditEvent() {
        var user = new AuthUser()
                .setId(1L)
                .setUsername("john_doe")
                .setEnabled(false);

        when(repository.findById(1L)).thenReturn(Optional.of(user));

        service.deleteById(1L);

        verify(repository).delete(user);
        verify(auditLogger).logUserDeletion(1L, "john_doe");
    }

    @Test
    @DisplayName("Should throw IllegalArgumentException when empty roles set is provided")
    void shouldThrowExceptionWhenEmptyRolesProvided() {
        assertThrows(IllegalArgumentException.class, () -> service.updateRoles(1L, Set.of()));
        verifyNoInteractions(auditLogger);
    }

    @Test
    @DisplayName("Should throw UserNotFoundException when user does not exist")
    void shouldThrowUserNotFoundException() {
        when(repository.findById(99L)).thenReturn(Optional.empty());

        assertThrows(UserNotFoundException.class, () -> service.disable(99L));
        verifyNoInteractions(auditLogger);
    }
}
