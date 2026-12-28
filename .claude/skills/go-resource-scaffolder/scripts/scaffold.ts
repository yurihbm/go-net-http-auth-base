import fs from 'fs';
import path from 'path';

// Parse arguments
const args = process.argv.slice(2);
const resourceNameArg = args.find(arg => !arg.startsWith('-'));
const isSingular = args.includes('--singular') || args.includes('-s');

if (!resourceNameArg) {
    console.error("Usage: npx tsx scaffold.ts <ResourceName> [--singular|-s]");
    console.error("Example: npx tsx scaffold.ts Product");
    console.error("Example: npx tsx scaffold.ts Auth --singular");
    process.exit(1);
}

// Helper functions for casing
function capitalize(str: string): string {
    return str.charAt(0).toUpperCase() + str.slice(1);
}

function camelize(str: string): string {
    return str.charAt(0).toLowerCase() + str.slice(1);
}

function separateWords(str: string, separator: string): string {
    return str.replace(/([a-z0-9])([A-Z])/g, `$1${separator}$2`).toLowerCase();
}

function pluralize(str: string): string {
    if (str.endsWith('y')) {
        return str.slice(0, -1) + 'ies';
    }
    return str + 's';
}

const Resource = capitalize(resourceNameArg);
const resource = camelize(resourceNameArg);
let Resources = pluralize(Resource);
let resources = pluralize(resource);

if (isSingular) {
    Resources = Resource;
    resources = resource;
}

const resources_snake = separateWords(resources, '_');
const resources_kebab = separateWords(resources, '-');

console.log(`Scaffolding resource: ${Resource} (Plural/File Base: ${resources_snake})`);

// Define paths
const rootDir = process.cwd();
const dirs = {
    domain: path.join(rootDir, 'internal', 'domain'),
    repositories: path.join(rootDir, 'internal', 'repositories'),
    services: path.join(rootDir, 'internal', 'services'),
    controllers: path.join(rootDir, 'internal', 'controllers'),
    factories: path.join(rootDir, 'internal', 'factories'),
    mocks: path.join(rootDir, 'internal', 'mocks'),
};

const templatesDir = path.join(__dirname, '..', 'templates');

// Ensure directories exist
for (const dir of Object.values(dirs)) {
    if (!fs.existsSync(dir)) {
        console.error(`Directory not found: ${dir}. Are you in the project root?`);
        process.exit(1);
    }
}

// Helper to load and replace template
function loadTemplate(filename: string, replacements: Record<string, string>): string {
    const templatePath = path.join(templatesDir, filename);
    if (!fs.existsSync(templatePath)) {
        throw new Error(`Template not found: ${templatePath}`);
    }

    let content = fs.readFileSync(templatePath, 'utf-8');

    // Perform replacements
    for (const [key, value] of Object.entries(replacements)) {
        // Replace {{Key}} with value globally
        const regex = new RegExp(`{{${key}}}`, 'g');
        content = content.replace(regex, value);
    }

    return content;
}

const replacements = {
    Resource,
    resource,
    Resources,
    resources,
    resources_snake,
    resources_kebab,
};

// Files to create
try {
    const files = [
        {
            path: path.join(dirs.domain, `${resources_snake}.go`),
            content: loadTemplate('domain.go.txt', replacements),
        },
        {
            path: path.join(dirs.repositories, `${resources_snake}_repository.go`),
            content: loadTemplate('repository.go.txt', replacements),
        },
        {
            path: path.join(dirs.services, `${resources_snake}_service.go`),
            content: loadTemplate('service.go.txt', replacements),
        },
        {
            path: path.join(dirs.controllers, `${resources_snake}_controller.go`),
            content: loadTemplate('controller.go.txt', replacements),
        },
        {
            path: path.join(dirs.factories, `${resources_snake}_factory.go`),
            content: loadTemplate('factory.go.txt', replacements),
        },
        {
            path: path.join(dirs.mocks, `${resources_snake}_repository_mock.go`),
            content: loadTemplate('repository_mock.go.txt', replacements),
        },
        {
            path: path.join(dirs.mocks, `${resources_snake}_service_mock.go`),
            content: loadTemplate('service_mock.go.txt', replacements),
        },
        {
            path: path.join(dirs.services, `${resources_snake}_service_test.go`),
            content: loadTemplate('service_test.go.txt', replacements),
        },
        {
            path: path.join(dirs.controllers, `${resources_snake}_controller_test.go`),
            content: loadTemplate('controller_test.go.txt', replacements),
        },
        {
            path: path.join(dirs.repositories, `${resources_snake}_repository_test.go`),
            content: loadTemplate('repository_test.go.txt', replacements),
        },
    ];

    // Write files
    files.forEach(file => {
        if (fs.existsSync(file.path)) {
            console.warn(`Skipping ${file.path}: File already exists.`);
        } else {
            fs.writeFileSync(file.path, file.content);
            console.log(`Created ${file.path}`);
        }
    });

    console.log("\nScaffolding complete!");
    console.log("Next steps:");
    console.log(`1. Wire the service in internal/factories/dependencies.go:`);
    console.log(`     - field:        ${Resources}Service domain.${Resources}Service`);
    console.log(`     - construction: ${resources}Service := services.New${Resources}Service(repositories.New${Resources}PostgresRepository(db))`);
    console.log(`     - literal:      ${Resources}Service: ${resources}Service,`);
    console.log(`2. Register the routes in internal/factories/handler.go (NewHandler): ${Resources}Factory(deps).RegisterRoutes(mux)`);
    console.log(`3. Add the ${resources_snake} table to postgres/migrations/000001_init_db.up.sql/.down.sql and "${resources_snake}" to truncateTables in internal/repositories/repositories_test.go.`);
    console.log(`4. Write postgres/queries/${resources_snake}_queries.sql, run make sqlc-gen and replace the placeholders in ${resources_snake}_repository.go (its integration tests fail until then).`);
    console.log("5. Add the fields to the domain model and DTOs (with validate tags, plus binding:\"optional\" on omittable ones), add the controller to markedRouter in internal/controllers/openapi_spec_test.go, then run make swagger-gen.");

} catch (error: any) {
    console.error("Error generating files:", error.message);
    process.exit(1);
}
