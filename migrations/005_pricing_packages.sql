-- Pricing v2: four development packages + three optional maintenance plans, all in pricing_plans.
-- kind: 'package' = one-off development package (price = starting price), 'maintenance' = optional monthly plan.
-- featured: the recommended package. compare: JSON array of "Row label: value" lines for the comparison table
-- ("Included" = tick, "—" = not included, anything else is shown as written).
-- The old category plans (002) are hidden, not deleted, so any admin edits to them survive; delete them in Admin if unwanted.
ALTER TABLE pricing_plans ADD COLUMN kind TEXT NOT NULL DEFAULT 'package' CHECK (kind IN ('package', 'maintenance'));
ALTER TABLE pricing_plans ADD COLUMN featured INTEGER NOT NULL DEFAULT 0 CHECK (featured IN (0, 1));
ALTER TABLE pricing_plans ADD COLUMN compare TEXT NOT NULL DEFAULT '[]';

UPDATE pricing_plans SET published = 0;

INSERT INTO pricing_plans (kind, name, description, price, featured, includes, compare, cta, sort) VALUES
  ('package', 'Starter',
   'For startups, individuals and small businesses establishing their online presence.',
   2999900, 0,
   '["Professional responsive website","Up to 5 pages","Modern UI/UX design","Mobile and tablet optimisation","Contact and enquiry forms","WhatsApp integration","Basic SEO setup","Basic analytics integration","Social media integration","Deployment assistance"]',
   '["Number of pages: Up to 5","Custom UI/UX: Modern","CMS: —","Admin dashboard: —","Backend development: —","Database: —","CRM: —","Authentication: —","Client portal: —","Workflow automation: —","API integrations: —","Analytics: Basic","SEO: Basic setup","Deployment assistance: Included"]',
   'Start with Starter', 10),
  ('package', 'Professional',
   'For growing businesses that need a dynamic website and content management capabilities.',
   5999900, 1,
   '["Everything in Starter","Advanced UI/UX design","Advanced animations and interactions","CMS integration","Custom admin dashboard","Dynamic content management","Blog and portfolio management","Backend development","Database integration","Enquiry management","Basic third-party API integrations","Deployment and configuration assistance"]',
   '["Number of pages: Scoped to project","Custom UI/UX: Advanced","CMS: Included","Admin dashboard: Included","Backend development: Included","Database: Included","CRM: —","Authentication: —","Client portal: —","Workflow automation: —","API integrations: Basic","Analytics: Basic","SEO: Basic setup","Deployment assistance: Included"]',
   'Choose Professional', 11),
  ('package', 'Business / Advanced',
   'For established businesses that need custom business functionality and digital workflows.',
   9999900, 0,
   '["Everything in Professional","Custom backend architecture","Advanced database design","CRM functionality","User authentication","Role-based access control","Admin and client dashboards","Business workflow automation","API integrations","Advanced reporting and analytics","Custom business modules","Deployment and technical documentation"]',
   '["Number of pages: Scoped to project","Custom UI/UX: Advanced","CMS: Included","Admin dashboard: Included","Backend development: Custom architecture","Database: Advanced design","CRM: Included","Authentication: Role-based","Client portal: Included","Workflow automation: Included","API integrations: Included","Analytics: Advanced reporting","SEO: Basic setup","Deployment assistance: With documentation"]',
   'Choose Business', 12),
  ('package', 'Custom Solutions',
   'For complex requirements, custom software and scalable digital products.',
   NULL, 0,
   '["Custom SaaS development","Complex web applications","Enterprise platforms","Advanced CRM and management systems","Custom APIs and integrations","Scalable backend architecture","Bespoke dashboards","Custom automation systems","Tailored infrastructure and architecture","Project-specific development scope"]',
   '["Number of pages: Custom","Custom UI/UX: Bespoke","CMS: Custom","Admin dashboard: Bespoke","Backend development: Scalable architecture","Database: Custom","CRM: Advanced","Authentication: Custom","Client portal: Custom","Workflow automation: Custom","API integrations: Custom","Analytics: Custom","SEO: Scoped to project","Deployment assistance: Tailored infrastructure"]',
   'Discuss your project', 13),
  ('maintenance', 'Essential',
   'Keeps a launched site healthy and up to date.',
   199900, 0,
   '["Basic website maintenance","Routine updates","Scheduled backups","Basic uptime and health checks","Minor technical fixes"]',
   '[]', 'Add Essential', 20),
  ('maintenance', 'Growth',
   'Hands-on help for sites that change and grow.',
   499900, 0,
   '["Everything in Essential","Content update assistance","Security checks","Performance monitoring","Priority technical assistance","Regular maintenance reports"]',
   '[]', 'Add Growth', 21),
  ('maintenance', 'Priority',
   'Closer monitoring and a monthly technical support allocation.',
   999900, 0,
   '["Everything in Growth","Priority support","More frequent technical monitoring","Advanced maintenance assistance","Performance improvements","Agreed monthly technical support allocation"]',
   '[]', 'Add Priority', 22);
