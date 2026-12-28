/*
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/* A pinentry program which always answers with the same password. */

#include <stdio.h>
#include <string.h>

int main(void)
{
	char line[1024];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("OK ready\n");
	while (fgets(line, sizeof(line), stdin)) {
		if (strncmp(line, "GETPIN", 6) == 0)
			printf("D sec%%72et\n");
		else
			printf("OK\n");
	}
	return 0;
}
