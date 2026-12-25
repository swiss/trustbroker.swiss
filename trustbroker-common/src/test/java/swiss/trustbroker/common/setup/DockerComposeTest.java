/*
 * Copyright (C) 2026 trustbroker.swiss team BIT
 *
 * This program is free software.
 * You can redistribute it and/or modify it under the terms of the GNU Affero General Public License
 * as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
 * without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 *
 * See the GNU Affero General Public License for more details.
 * You should have received a copy of the GNU Affero General Public License along with this program.
 * If not, see <https://www.gnu.org/licenses/>.
 */

package swiss.trustbroker.common.setup;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;

class DockerComposeTest {

	private static final Path COMPOSE_FILE = Path.of("../trustbroker-install/docker/docker-compose.yml");

	// our images are published below the 'swiss' GitHub organisation
	@Test
	void trustbrokerImagesUsePublicRegistryPath() throws IOException {
		try (var lines = Files.lines(COMPOSE_FILE)) {
			var images = lines.map(String::trim)
							  .filter(line -> line.startsWith("image: ghcr.io/"))
							  .map(line -> line.substring("image: ".length()))
							  .toList();
			assertThat(images, containsInAnyOrder(
					"ghcr.io/swiss/trustbroker-application:latest",
					"ghcr.io/swiss/trustbroker-samlmock:latest"));
		}
	}

}
