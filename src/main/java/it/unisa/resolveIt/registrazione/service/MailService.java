package it.unisa.resolveIt.registrazione.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class MailService {

    private final JavaMailSender mailSender;
    private static final String SENDER_ADDRESS = "ResolveIT <no-reply@resolveit.local>";
    private final long confirmationExpirationHours;

    public MailService(JavaMailSender mailSender,
                        @Value("${app.registration.confirmation-expiration-hours:2}") long confirmationExpirationHours) {
        this.mailSender = mailSender;
        this.confirmationExpirationHours = confirmationExpirationHours;
    }

    public void sendConfirmationEmail(String recipient, String confirmationUrl) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(SENDER_ADDRESS);
        message.setTo(recipient);
        message.setSubject("Conferma il tuo account ResolveIT");
        message.setText("Per confermare il tuo account, apri questo link entro "
                + confirmationExpirationHours + " ore:\n" + confirmationUrl);
        mailSender.send(message);
    }
}
