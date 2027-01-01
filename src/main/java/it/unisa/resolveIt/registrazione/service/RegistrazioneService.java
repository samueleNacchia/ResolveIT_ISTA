package it.unisa.resolveIt.registrazione.service;

import it.unisa.resolveIt.registrazione.dto.RegistraUtenteDTO;
import org.springframework.security.core.userdetails.UserDetails;

public interface RegistrazioneService {
    /**
     * Registra un nuovo cliente nel sistema.
     * Valida i dati forniti, effettua l'hashing della password e salva l'entitá nel database.
     * L'account resta disabilitato fino alla conferma dell'indirizzo email.
     *
     * @param userDto oggetto che contiene i dati del cliente da registrare
     * @return un oggetto {@link UserDetails} di Spring Security che rappresenta il cliente appena registrato
     */
    public UserDetails registerClient(RegistraUtenteDTO userDto);

    /**
     * Conferma l'indirizzo email del cliente usando il token ricevuto via email.
     *
     * @param token token di conferma
     */
    public UserDetails confirmClientEmail(String token);

    /**
     * Invia un nuovo link di conferma se l'indirizzo appartiene a un cliente non ancora verificato.
     *
     * @param email indirizzo email del cliente
     */
    public void resendConfirmationEmail(String email);

    /**
     * Registra un nuovo operatore nel sistema.
     * Valida i dati forniti e salva l'entitá Operatore nel database.
     *
     * @param userDto oggetto che contiene i dati dell'operatore da registrare
     */
    public void registerOperator(RegistraUtenteDTO userDto);
}
