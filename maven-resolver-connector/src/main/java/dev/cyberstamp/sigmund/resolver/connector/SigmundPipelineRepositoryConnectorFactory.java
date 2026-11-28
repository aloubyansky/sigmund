package dev.cyberstamp.sigmund.resolver.connector;

import dev.cyberstamp.sigmund.resolver.SigmundSessionVerifier;
import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;
import org.apache.maven.execution.MavenSession;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.repository.RemoteRepository;
import org.eclipse.aether.spi.connector.PipelineRepositoryConnectorFactory;
import org.eclipse.aether.spi.connector.RepositoryConnector;

/**
 * Contributes the {@link SigmundRepositoryConnector} to Maven Resolver's connector pipeline, so every download from
 * a remote repository is verified before resolution hands it on.
 *
 * <p>
 * Each remote repository's transferring connector is wrapped when the session verifies
 * ({@link SigmundSessionVerifier#get}); when verification is off the pipeline is left as it is. The priority places
 * this connector innermost, directly around the transferring connector, inside the offline and remote repository
 * filtering connectors, so it sees exactly what is fetched.
 */
@Singleton
@Named(SigmundPipelineRepositoryConnectorFactory.NAME)
public final class SigmundPipelineRepositoryConnectorFactory implements PipelineRepositoryConnectorFactory {

    /**
     * The component name, under which Sisu binds the factory and Resolver names it in the pipeline.
     */
    public static final String NAME = "sigmund";

    private static final float PRIORITY = 20000;

    private final Provider<MavenSession> mavenSession;

    /**
     * Creates the factory.
     *
     * @param mavenSession the Maven session, whose root directory holds the project's {@code sigmund.yaml}
     */
    @Inject
    public SigmundPipelineRepositoryConnectorFactory(Provider<MavenSession> mavenSession) {
        this.mavenSession = mavenSession;
    }

    /**
     * Wraps the transferring connector of {@code repository} in a Sigmund connector, or returns it unwrapped when
     * the session does not verify.
     *
     * @param session the session, whose configuration decides whether and how it verifies
     * @param repository the remote repository the delegate transfers from
     * @param delegate the connector transferring from it
     * @return the Sigmund connector around {@code delegate}, or {@code delegate} itself
     * @throws dev.cyberstamp.sigmund.core.PolicyConfigException if the session's {@code sigmund.yaml} cannot be
     *         loaded or its policy compiled
     */
    @Override
    public RepositoryConnector newInstance(
            RepositorySystemSession session, RemoteRepository repository, RepositoryConnector delegate) {
        SigmundSessionVerifier verifier = SigmundSessionVerifier.get(session,
                () -> SigmundSessionVerifier.rootDirectory(mavenSession.get()));
        return verifier == null ? delegate : new SigmundRepositoryConnector(session, repository, delegate, verifier);
    }

    @Override
    public float getPriority() {
        return PRIORITY;
    }
}
