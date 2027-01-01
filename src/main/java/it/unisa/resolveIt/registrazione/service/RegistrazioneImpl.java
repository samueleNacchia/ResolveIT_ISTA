package it.unisa.resolveIt.registrazione.service;

import it.unisa.resolveIt.common.MailService;
import it.unisa.resolveIt.model.entity.Cliente;
import it.unisa.resolveIt.model.entity.Operatore;
import it.unisa.resolveIt.model.repository.ClienteRepository;
import it.unisa.resolveIt.model.repository.GestoreRepository;
import it.unisa.resolveIt.model.repository.OperatoreRepository;
import it.unisa.resolveIt.registrazione.dto.RegistraUtenteDTO;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

@Service
public class RegistrazioneImpl implements RegistrazioneService{

    @Autowired
    private ClienteRepository clienteRepository;

    @Autowired
    private OperatoreRepository operatoreRepository;

    @Autowired
    private GestoreRepository gestoreRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private MailService mailService;

    @Value("${app.base-url:http://localhost:8080}")
    private String baseUrl;

    @Value("${app.registration.confirmation-expiration-hours:2}")
    private long confirmationExpirationHours;

    @Override
    @PreAuthorize("isAnonymous()")
    @Transactional
    public UserDetails registerClient(RegistraUtenteDTO dto) {
        validateRegistration(dto);
        String passwordHash = passwordEncoder.encode(dto.getPassword());

        Cliente nuovoCliente = new Cliente(dto.getNome(), dto.getCognome(), dto.getEmail(), passwordHash);
        String token = createConfirmationToken(nuovoCliente);
        Cliente clienteSalvato = clienteRepository.save(nuovoCliente);
        sendConfirmationEmail(clienteSalvato, token);
        return clienteSalvato;
    }

    @Override
    @Transactional
    public UserDetails confirmClientEmail(String encodedToken) {
        String token;
        try {
            token = new String(Base64.getUrlDecoder().decode(encodedToken), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException exception) {
            throw new RuntimeException("Link di conferma non valido o scaduto.");
        }

        Optional<Cliente> clienteDaConfermare = clienteRepository.findByTokenConferma(hashToken(token));
        Cliente cliente = clienteDaConfermare
                .orElseThrow(() -> new RuntimeException("Link di conferma non valido o scaduto."));
        if (cliente.getScadenzaTokenConferma() == null
                || !cliente.getScadenzaTokenConferma().isAfter(LocalDateTime.now())) {
            if (!cliente.isEmailConfermata() && cliente.isAttivo()) {
                String newToken = createConfirmationToken(cliente);
                clienteRepository.save(cliente);
                sendConfirmationEmail(cliente, newToken);
                return cliente;
            }
            throw new RuntimeException("Link di conferma non valido o scaduto.");
        }

        cliente.confermaEmail();
        clienteRepository.save(cliente);
        return cliente;
    }

    @Override
    @Transactional
    public void resendConfirmationEmail(String email) {
        Cliente cliente = clienteRepository.findByEmail(email);
        if (cliente == null || cliente.isEmailConfermata() || !cliente.isAttivo()) {
            return;
        }

        String token = createConfirmationToken(cliente);
        clienteRepository.save(cliente);
        sendConfirmationEmail(cliente, token);
    }


    @Override
    @PreAuthorize("hasAuthority('GESTORE')")
    public void registerOperator(RegistraUtenteDTO dto) {
        validateRegistration(dto);
        String passwordHash = passwordEncoder.encode(dto.getPassword());

        Operatore nuovoOperatore = new Operatore(dto.getNome(), dto.getCognome(), dto.getEmail(), passwordHash);
        operatoreRepository.save(nuovoOperatore);
    }


    private void validateRegistration(RegistraUtenteDTO dto) {
        if (clienteRepository.existsByEmail(dto.getEmail()) ||
                operatoreRepository.existsByEmail(dto.getEmail()) ||
                gestoreRepository.existsByEmail(dto.getEmail())) {
            throw new RuntimeException("Email già in uso!");
        }
        if (!dto.getPassword().equals(dto.getConfermaPassword())) {
            throw new RuntimeException("Le password non coincidono!");
        }
    }

    private String hashToken(String token) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("Algoritmo di hashing non disponibile.", exception);
        }
    }

    private String createConfirmationToken(Cliente cliente) {
        String token = UUID.randomUUID().toString();
        cliente.richiediConfermaEmail(hashToken(token),
                LocalDateTime.now().plusHours(confirmationExpirationHours));
        return token;
    }

    private void sendConfirmationEmail(Cliente cliente, String token) {
        String encodedToken = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(token.getBytes(StandardCharsets.UTF_8));
        mailService.sendConfirmationEmail(cliente.getEmail(),
                baseUrl.replaceAll("/+$", "") + "/register/confirm?token=" + encodedToken);
    }

}
