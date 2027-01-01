package it.unisa.resolveIt.registrazione.control;

import it.unisa.resolveIt.registrazione.dto.RegistraUtenteDTO;
import it.unisa.resolveIt.registrazione.service.RegistrazioneService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class RegistrazioneController {

    @Autowired
    private RegistrazioneService registrazioneService;

    @Autowired
    private SecurityContextRepository securityContextRepository;

    //GET: Mostra il form vuoto quando apri la pagina
    @GetMapping("/register")
    public String showRegistrationForm(Model model) {

        //Passiamo un DTO vuoto all'HTML per "ospitare" i dati
        model.addAttribute("utenteDTO", new RegistraUtenteDTO());
        return "registrazione";
    }

    //POST: Riceve i dati quando premi "Registrati"

    @PostMapping("/register")
    public String registerClientController(@Valid @ModelAttribute("utenteDTO") RegistraUtenteDTO dto,
                                           BindingResult result, Model model,
                                           RedirectAttributes redirectAttributes) {

        if (dto.getPassword() != null && !dto.getPassword().isEmpty()) {
            if (!dto.getPassword().equals(dto.getConfermaPassword())) {
                // Aggiungiamo l'errore SOLO al campo confermaPassword
                result.rejectValue("confermaPassword", "error.match", "Le password non coincidono!");
            }
        }

        //Controllo validazione formale (es. campi vuoti)
        if (result.hasErrors()) {
            return "registrazione";
        }

        try {
            registrazioneService.registerClient(dto);
            redirectAttributes.addFlashAttribute("email", dto.getEmail());
            return "redirect:/registrazione-in-attesa";

        } catch (Exception e) {
            //Errore logico (errore del service)
            model.addAttribute("errorMessage", e.getMessage());
            return "registrazione";
        }
    }

    @GetMapping({"/registrazione-in-attesa", "/register/pending"})
    public String showRegistrationPendingPage() {
        return "registrazione-in-attesa";
    }

    @PostMapping("/register/resend")
    public String resendConfirmationEmail(@RequestParam String email, RedirectAttributes redirectAttributes) {
        registrazioneService.resendConfirmationEmail(email);
        redirectAttributes.addFlashAttribute("email", email);
        redirectAttributes.addFlashAttribute("successMessage",
                "Se l'indirizzo è associato a un account non verificato, riceverai un nuovo link di conferma.");
        return "redirect:/registrazione-in-attesa";
    }

    @GetMapping("/register/confirm")
    public String confirmClientEmail(@RequestParam String token, RedirectAttributes redirectAttributes,
                                     HttpServletRequest request, HttpServletResponse response) {
        try {
            UserDetails client = registrazioneService.confirmClientEmail(token);
            if (!client.isEnabled()) {
                redirectAttributes.addFlashAttribute("email", client.getUsername());
                redirectAttributes.addFlashAttribute("successMessage",
                        "Il link è scaduto. Ti abbiamo inviato un nuovo link di conferma.");
                return "redirect:/registrazione-in-attesa";
            }
            Authentication authentication = UsernamePasswordAuthenticationToken.authenticated(
                    client, null, client.getAuthorities());
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authentication);
            SecurityContextHolder.setContext(context);
            if (request.getSession(false) != null) {
                request.changeSessionId();
            }
            securityContextRepository.saveContext(context, request, response);
            redirectAttributes.addFlashAttribute("successMessage",
                    "Email confermata. Benvenuto su ResolveIT.");
            return "redirect:/ticket/home";
        } catch (RuntimeException exception) {
            redirectAttributes.addFlashAttribute("errorMessage", exception.getMessage());
            return "redirect:/login-form";
        }
    }

}
