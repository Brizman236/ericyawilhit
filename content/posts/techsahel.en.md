---
title: "AWS Infrastructure as Code: Deploying TechSahel with Terraform"
date: 2026-10-27T00:00:00Z
draft: false
tags: ["AWS", "Cloud Engineering", "Terraform", "EC2", "Amazon RDS", "Amazon S3", "IAM"]
description: "Deploying a web application on AWS with Terraform: network design, EC2 hosting, PostgreSQL on RDS, image storage on S3, and permissions and secrets management."
showToc: true
TocOpen: false
cover:
  image: "/images/techsahel.cover.en.png"
  relative: false
---

# 1. Introduction — From Application Workload to the Cloud

TechSahel is a fictional Senegalese SME specializing in IT solutions. To showcase its product catalog and allow customers to request quotes, the company has a web application that it wants to make accessible over the Internet.

The goal of this project is to deploy this application on AWS by building an infrastructure capable of hosting the workload, managing its dependencies, and controlling communications between its components.

Beyond application deployment, this project provides an opportunity to put several Cloud Engineering skills into practice:

- **Network design:** building a VPC, organizing subnets, configuring route tables, and enabling Internet access according to resource requirements.
    
- **Cloud service integration:** connecting an EC2 instance, an Amazon RDS database, an Amazon S3 bucket, and AWS services for configuration and secrets management.
    
- **Application deployment:** running the application on EC2, managing its lifecycle with systemd, and exposing the web service through Nginx.
    
- **Identity and permissions management:** using IAM to authorize the interactions required by AWS services and applying the principle of least privilege.
    
- **Workload validation:** verifying that the application's features and dependencies work correctly after deployment.
    

The project deliberately focuses on a relatively small application workload. The goal is not to build a highly available enterprise infrastructure, but to understand how to design, deploy, and secure the components required to run a web application in the cloud.

---

## Project Resources

- **Infrastructure code:** [TechSahel Infrastructure — Terraform](https://github.com/Brizman236/techsahel-infrastructure)
    
- **Application code:** [TechSahel Product Catalog](https://github.com/Brizman236/lab_aws_deploy_web_app_source_code)
    

---

# 2. The Workload — Understanding What We Are Deploying

Before designing the infrastructure, we need to understand the application's features and the data it handles. These elements determine its storage requirements, the interactions between components, and the controls that need to be implemented.

The TechSahel application provides four main features:

- **Product catalog:** browse the products offered by the company.
    
- **Search:** find products using different criteria.
    
- **Product details:** view detailed information about a product, including its description, price, and image.
    
- **Quote requests:** submit an inquiry about a specific product or the company's services more generally.
    

These features involve several categories of data:

- **Categories:** organize products into meaningful groups.
    
- **Products:** contain the descriptive and commercial information required to display the catalog.
    
- **Quote requests:** store messages submitted by visitors and their optional association with a product.
    
- **Product images:** static files used by the catalog pages.
    

Categories, products, and quote requests have structured relationships. A product belongs to a category, while a quote request may be associated with a product, but this relationship is not mandatory. These relationships justify the use of a relational database, where constraints and foreign keys help maintain data consistency.

Images, on the other hand, do not need to be stored as binary data in the database. They can be stored in object storage, while the database retains only their references.

This distinction between relational data and static files directly informs the choice of AWS services: Amazon RDS for structured data and Amazon S3 for images. It also helps keep each component's responsibilities clearly defined.

The functional scope remains deliberately simple: the application does not provide customer accounts, visitor authentication, a shopping cart, or online payments. It serves as a product catalog and an entry point for quote requests.

# 3. Designing the Architecture — Separating Responsibilities

The TechSahel architecture is based on separating responsibilities across application components, storage services, and configuration and access-control mechanisms.

This separation addresses the workload's requirements without concentrating every function on a single server. It also makes the application's dependencies easier to understand and allows individual components to evolve independently.

## 3.1. AWS Infrastructure Topology

The topology below represents the organization of the AWS resources deployed to host TechSahel. It highlights network boundaries, component placement, and the main communication flows required for the application to operate.

It distinguishes the public entry point, where Nginx receives HTTP requests on EC2, from the data resources that remain accessible within the private network. It also illustrates the separation between relational data, product images, and the configuration and secrets management mechanisms.

![](/images/techsahel-infrastructure.fr.png)
_Figure 1 — TechSahel AWS infrastructure topology._

## 3.2. Separating Application Responsibilities from Data Storage

The Flask application runs on an Amazon EC2 instance. This instance hosts the application logic and processes requests received by the web server.

Business data is externalized to Amazon RDS for PostgreSQL. The application uses this database to retrieve products and categories and to store quote requests. This separation prevents data persistence from depending on the lifecycle of the EC2 instance.

Product images are stored in Amazon S3. The database stores only the references required to display them. Images are then served from their S3 URLs according to the access rules defined for the relevant objects.

Configuration and secrets are also managed separately from the application code. AWS Systems Manager Parameter Store stores the application's runtime configuration, while AWS Secrets Manager stores sensitive information required at runtime, including database credentials and the Flask signing key.

This organization avoids embedding production-specific settings and secrets directly in the source code. It also allows configuration to evolve without requiring changes to the application's business logic.

## 3.3. Network Segmentation and Communication Controls

The infrastructure is deployed inside an AWS VPC to establish an isolated network environment and control communications between components.

The VPC contains three subnets: one public subnet intended for the EC2 instance and two private subnets used for database placement and the RDS DB subnet group.

The public subnet has a route to an Internet Gateway. The EC2 instance receives a public IPv4 address that allows visitors to access the application over the Internet. This address is assigned automatically and may change during the instance's lifecycle.

Amazon RDS is placed in the private subnets and is not directly exposed to the Internet. Communication between the application and the database takes place over the VPC's private network.

Two security groups control the main traffic flows:

- **EC2 security group:** allows inbound HTTP traffic on port 80 from the Internet. Gunicorn listens only on the local address `127.0.0.1:8000`, ensuring that external requests pass through Nginx rather than accessing the application server directly.
    
- **RDS security group:** allows inbound PostgreSQL traffic on port 5432 only from the EC2 security group.
    

This segmentation reduces the database's direct exposure and limits the communication paths required by the workload. It does not make the infrastructure invulnerable, but it helps reduce its attack surface.

## 3.4. Identity and Permissions Management

Access control relies on several distinct identities, each operating within a specific scope.

For interactions with AWS services, an IAM role is associated with an instance profile attached to EC2. This role allows the application to retrieve the required parameters from Parameter Store and secrets from Secrets Manager. Permissions are restricted to the actions and resources required by the workload, without embedding permanent AWS access keys in the application code.

Database access uses a dedicated PostgreSQL account for the application. Its permissions are limited to the operations required by the business data: reading products and categories and storing quote requests. The corresponding authentication information is kept in Secrets Manager.

At the operating-system level, the application runs under a dedicated Linux service account named `techsahel`. This account is separate from the administrative user used for maintenance. The application process therefore operates with limited local permissions, restricted to what it needs to access its files and run the service.

Finally, the S3 bucket allows public read access to the images intended for visitors, according to the access policy defined for the relevant objects. This exposure is separate from the IAM permissions granted to the EC2 instance: the instance role does not need S3 read permissions to construct public image URLs when the images are served directly from the bucket.

Together, these choices help prevent a single identity from having unrestricted access to every resource. Network permissions, AWS permissions, database privileges, and Linux permissions provide complementary controls, each suited to its own scope.

# 4. Limitations and Technical Trade-offs

Deploying TechSahel showed me that a cloud architecture is more than a collection of services. Every decision comes with benefits, constraints, and sometimes risks that must be accepted, mitigated, or deferred according to the project's objectives.

The goal was to deploy a functional workload, understand the mechanisms connecting its components, and practice Cloud Engineering fundamentals. Building a highly available production platform from the outset was not part of the scope.

## 4.1. Availability and Fault Tolerance

The application relies on a single EC2 instance and an Amazon RDS instance configured in Single-AZ mode. This architecture separates compute from the database while keeping the infrastructure relatively simple.

However, it introduces a potential single point of failure at each layer. If the EC2 instance becomes unavailable, the application can no longer respond to visitors. If the database becomes inaccessible, features that depend on its data cannot operate normally.

Having two private subnets in the RDS subnet group does not mean that the database is deployed across multiple Availability Zones. The number of subnets available to RDS and the database's actual deployment mode are two different concepts.

For this project, I accepted this limitation to keep the architecture simple. A future improvement could include Multi-AZ deployment for RDS and an automated mechanism to replace or restart the application server.

These improvements are not interchangeable: database high availability alone does not guarantee application availability.

## 4.2. Public Exposure and the Absence of a Domain Name

The application is accessible through a public IPv4 address automatically assigned to the EC2 instance. Nginx receives HTTP requests on port 80 and forwards them to Gunicorn, which listens only on the local interface at `127.0.0.1:8000`.

This configuration limits the direct exposure of the application server: port 8000 is not open to the Internet, and visitors access the application through Nginx.

However, using a dynamic public IPv4 address creates an operational limitation. The address may change when the instance is stopped and started again. In addition, the application currently has neither a custom domain name nor HTTPS configured.

Keeping this configuration helps limit the project's scope. It does not mean that HTTP is suitable for a production deployment serving real users.

A future improvement could introduce a domain name, a stable IP address if required, and a TLS certificate to encrypt communications between visitors and the server.

## 4.3. Image Management and Object Storage Exposure

Product images are hosted in Amazon S3, while the database stores their references. This separation avoids storing binary files directly in PostgreSQL and allows the application to construct image URLs from configuration.

In the current implementation, the images are publicly accessible from S3. The application therefore does not need to retrieve each file itself using its IAM role to display it to visitors.

This choice simplifies the catalog, but it requires careful control over which objects are publicly exposed. Making product images public must not result in exposing files that are not intended for public distribution.

A possible improvement would be to place the images behind Amazon CloudFront or use private bucket access if the requirements justify it. The choice would depend on distribution requirements, traffic volume, and the desired level of access control.

## 4.4. Observability and Incident Response

The application provides logs, a `/health` endpoint, and checks that help verify its operation and database connectivity. These mechanisms support post-deployment validation and initial troubleshooting.

However, they do not constitute a complete observability strategy. A health endpoint can confirm that a service responds at the time of a check, but it cannot by itself detect every degradation, retain a performance history, or trigger an intervention when an incident occurs.

For this workload, I did not consider it necessary to immediately add a dedicated SIEM or EDR platform. This decision reflects the project's scope, not an absence of risk: even a public catalog can face exploitation attempts, form abuse, or service interruptions.

In an enterprise infrastructure with multiple servers, identities, applications, and log sources, centralized monitoring and detection mechanisms would become more relevant. A future evolution of TechSahel could begin with metrics, alerts, and centralized logs tailored to the workload's actual needs.

## 4.5. Infrastructure Automation and Reproducibility

The deployment involved configuring and connecting several AWS services: VPC, subnets, security groups, EC2, RDS, S3, IAM, Systems Manager Parameter Store, and Secrets Manager.

However, a successful deployment does not automatically mean that it can be reproduced easily. When resources and configurations are created or modified manually, some of the knowledge required to rebuild them may remain in the history of operational actions rather than in version-controlled code.

This is one reason why Terraform infrastructure code is an important project deliverable. The goal is to describe resources, dependencies, and parameters in version-controlled files, making changes easier to review and deployments more reproducible.

Nevertheless, two stages must be distinguished: an infrastructure that has already been deployed and verified manually, and its subsequent formalization in Terraform. The presence of Terraform files in the repository does not, by itself, prove that the existing infrastructure was originally created by Terraform.

## 4.6. A Deliberately Limited Scope

Finally, TechSahel remains a monolithic application running on a single EC2 instance. It has no customer account system, shopping cart, or online payment functionality. Visitors can browse the catalog and submit quote requests.

This simplicity is intentional. It allows the project to focus on deployment, network segmentation, technical identities, externalized configuration, secrets management, and the relationships between cloud services.

The project does not aim to demonstrate every AWS capability. Instead, it shows how a relatively simple application workload can be deployed while accounting for separate responsibilities, practical constraints, and explainable technical decisions.

Potential improvements should be evaluated against future requirements: expected availability, data exposure, traffic volume, security requirements, and operating costs. Not every improvement is a prerequisite for the project's original educational objective.

# 5. Deployment Validation

After deploying the infrastructure with Terraform and configuring the EC2 instance, I performed a series of checks to confirm that the components worked together and that the application met the defined requirements.

Validation covered three areas: application functionality, communication between components, and network exposure.

## 5.1. Functional Validation

The main features were tested through a web browser: displaying the home page, browsing the catalog, searching for products, opening product details, and submitting a quote request.

These checks confirmed that the application was accessible over the Internet and that the essential user journeys were operational.

  ![](/images/Pasted%20image%2020261027134442.png)
_Figure 2 — TechSahel's public interface after deployment on AWS._

  
![](/images/Pasted%20image%2020261027134515.png)
_Figure 3 — Verification of an application business feature._

## 5.2. Infrastructure and Component Communication Validation

The application relies on several services with distinct responsibilities: EC2 hosts the application server, RDS stores relational data, and S3 provides product images. Parameter Store and Secrets Manager provide the configuration and secrets required at runtime.

The successful operation of the catalog and access to its data helped confirm that these components were correctly integrated in the tested scenario.

The `/health` endpoint was also queried. It returned HTTP status 200 and a JSON response indicating that the application and database were available at the time of the check.

  
![](/images/Pasted%20image%2020261027134615.png)
_Figure 4 — Health check confirming application and database availability at the time of testing._

## 5.3. Network Exposure Verification

I also checked the application's access path. Public HTTP requests reach Nginx, which forwards them to Gunicorn on the local interface of the EC2 instance.

Because port 8000 is not open in the instance's security group, it cannot be accessed directly from the Internet. This check confirms that public access follows the intended entry point on port 80.

  
![](/images/Pasted%20image%2020261027134729.png)
_Figure 5 — Network exposure verification: access through the public entry point and no direct access to the application port._

## 5.4. Validation Summary

The checks confirmed that the main features were operational and that the components required by the workload communicated correctly under the tested conditions.

These results validate the deployment scenario that was carried out. However, they do not demonstrate high availability, the ability to sustain heavy workloads, or the absence of vulnerabilities. Those aspects would require additional, specific tests.

# Conclusion — From Deployment to Workload Understanding

The TechSahel project allowed me to practice Cloud Engineering fundamentals by deploying an application workload whose structure is realistic, even though its business context is fictional.

Beyond making the catalog available online, this project involved network segmentation, identity and permissions management, separation of data and assets, externalized configuration, secrets management, and application deployment on EC2. Terraform was used to describe the infrastructure as code, while configuring the instance still required manual operations.

Most importantly, this experience taught me that a functional workload is not enough to demonstrate the quality of an architecture. It is also necessary to understand the communications between its components, the permissions granted, the availability limitations, and the consequences of the decisions made.

TechSahel is neither a highly available architecture nor a platform ready to meet every production requirement. It is a functional foundation whose technical decisions can be explained, limitations identified, and future improvements considered.

The goal of this project was not to use as many AWS services as possible, but to understand how to combine them coherently to meet a workload's needs.

This is the approach I intend to continue pursuing: build, observe, understand the underlying mechanisms, and progressively improve architectures based on concrete requirements.