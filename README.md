###### \# 🏥 Healthcare Portal

###### 

###### \### Your Health, Your Records, Your Control.

###### 

###### A secure, role-based Healthcare Management Portal designed to manage healthcare information and provide controlled access to medical records for patients, doctors, and administrators.

###### 

###### \---

###### 

###### \## 📌 Project Overview

###### 

###### The Healthcare Portal is a web-based application developed using Python Flask, HTML, CSS, JavaScript, and database technologies.

###### 

###### It provides a centralized platform where users can register, log in, access role-specific dashboards, and manage healthcare-related information.

###### 

###### The project focuses on data privacy, secure authentication, encrypted medical records, and permission-based access.

###### 

###### \## ✨ Key Features

###### 

###### \- \*\*Role-Based Access Control:\*\* Separate access for patients, doctors, and administrators.

###### \- \*\*User Registration and Login:\*\* Secure account creation and authentication.

###### \- \*\*Email OTP Verification:\*\* OTP-based verification through email.

###### \- \*\*Medical Record Management:\*\* Store and access healthcare records.

###### \- \*\*AES-256-GCM Encryption:\*\* Protect sensitive medical information.

###### \- \*\*Permission Management:\*\* Control access to medical records.

###### \- \*\*Patient Dashboard:\*\* Access patient-related information.

###### \- \*\*Doctor Dashboard:\*\* Manage doctor-related information and authorized records.

###### \- \*\*Admin Dashboard:\*\* Manage portal users and administrative activities.

###### \- \*\*Email Notifications:\*\* Send OTP and relevant email alerts.

###### 

###### \## 🛠️ Technologies Used

###### 

###### | Technology | Purpose |

###### |---|---|

###### | Python | Backend programming |

###### | Flask | Web application framework |

###### | HTML5 | Web page structure |

###### | CSS3 | Styling and design |

###### | JavaScript | Frontend interactivity |

###### | SQLite / MySQL | Database technologies |

###### | AES-256-GCM | Data encryption |

###### | SMTP | Email OTP and notifications |

###### | Git \& GitHub | Version control |

###### 

###### \## 📂 Project Structure

###### 

###### ```text

###### Healthcare-Portal/

###### │

###### ├── app.py

###### ├── database.py

###### ├── email\_helper.py

###### ├── encryption.py

###### ├── requirements.txt

###### ├── .env.example

###### ├── .gitignore

###### │

###### ├── static/

###### │   ├── css/

###### │   │   └── portal.css

###### │   └── js/

###### │       └── portal.js

###### │

###### ├── templates/

###### │   ├── login.html

###### │   ├── register.html

###### │   └── other dashboard and portal pages

###### │

###### ├── part2\_medical\_records\_schema.sql

###### ├── part3\_permissions\_schema.sql

###### ├── part4\_encryption\_schema.sql

###### ├── part5\_otp\_alerts\_schema.sql

###### │

###### └── README.md

###### ```

###### 

###### \*Note: The structure above highlights the main project files and directories.\*

###### 

###### \## ⚙️ Installation and Setup

###### 

###### \### 1. Clone the Repository

###### 

###### ```bash

###### git clone https://github.com/radha1251040226-lab/Healthcare-Portal.git

###### ```

###### 

###### \### 2. Open the Project Folder

###### 

###### ```bash

###### cd Healthcare-Portal

###### ```

###### 

###### \### 3. Create a Virtual Environment

###### 

###### ```bash

###### python -m venv .venv

###### ```

###### 

###### \### 4. Activate the Virtual Environment

###### 

###### \*\*For Windows PowerShell:\*\*

###### 

###### ```powershell

###### .venv\\Scripts\\Activate

###### ```

###### 

###### \*\*For Windows Command Prompt:\*\*

###### 

###### ```cmd

###### .venv\\Scripts\\activate.bat

###### ```

###### 

###### \### 5. Install Required Dependencies

###### 

###### ```bash

###### pip install -r requirements.txt

###### ```

###### 

###### \### 6. Configure Environment Variables

###### 

###### Create a `.env` file in the root project directory using `.env.example` as a reference.

###### 

###### Add the required configuration values, such as:

###### 

###### \- Database configuration

###### \- Email SMTP settings

###### \- Email credentials

###### \- Encryption key and other required application secrets

###### 

###### Use the variable names and format specified in `.env.example`.

###### 

###### \*\*Important:\*\* Never upload your actual `.env` file or private credentials to GitHub.

###### 

###### \## ▶️ How to Run the Project

###### 

###### After completing the installation and configuration, follow these steps.

###### 

###### \*\*Step 1: Open the project directory\*\*

###### 

###### ```powershell

###### cd Healthcare-Portal

###### ```

###### 

###### \*\*Step 2: Activate the virtual environment\*\*

###### 

###### ```powershell

###### .venv\\Scripts\\Activate

###### ```

###### 

###### \*\*Step 3: Run the Flask application\*\*

###### 

###### ```bash

###### python app.py

###### ```

###### 

###### \*\*Step 4: Open the application in your browser\*\*

###### 

###### ```text

###### http://127.0.0.1:5000/

###### ```

###### 

###### The application will start on the local Flask development server. Use the URL displayed in your terminal if it differs.

###### 

###### \*\*To stop the application:\*\* Press `Ctrl + C` in the terminal.

###### 

###### \## 🔐 Security Features

###### 

###### \- AES-256-GCM encryption for sensitive medical information.

###### \- OTP-based email verification.

###### \- Role-based access control.

###### \- Permission-based medical record access.

###### \- Environment variables for storing sensitive configuration.

###### \- `.gitignore` rules to prevent uploading private files and credentials.

###### 

###### \## 📋 Requirements

###### 

###### \- Python 3.10 or compatible version

###### \- Visual Studio Code (recommended)

###### \- pip package manager

###### \- Web browser

###### \- Internet connection for email services and dependency installation

###### \- Configured database and email settings

###### 

###### \## 👩‍💻 Developer

###### 

###### \*\*Radha Shinde\*\*

###### 

###### CSE – Data Science

###### 

###### Vishwakarma Institute of Technology, Pune

###### 

###### \## 🔗 Project Links

###### 

###### \- \*\*GitHub Repository:\*\* https://github.com/radha1251040226-lab/Healthcare-Portal

###### 

###### \---

###### 

###### \## 🎓 Project Information

###### 

###### This project was developed as an academic project to explore web application development, healthcare information management, database integration, authentication, access control, and data encryption.

###### 

###### \*\*Healthcare Portal — Your Health, Your Records, Your Control.\*\*

