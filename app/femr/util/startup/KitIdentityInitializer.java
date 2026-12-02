package femr.util.startup;

import com.google.inject.Inject;
import femr.business.services.core.IKitIdentityService;
import play.Logger;

/**
 * Initializes the persistent kit identity during application startup.
 *
 * Binding this class as an eager singleton makes identity creation happen once
 * after the application has loaded its database-backed dependencies.
 */
public class KitIdentityInitializer {

    @Inject
    public KitIdentityInitializer(IKitIdentityService kitIdentityService) {
        String kitId = kitIdentityService.getKitId();
        Logger.info("KitIdentityInitializer", "Kit identity initialized: " + kitId);
    }
}
